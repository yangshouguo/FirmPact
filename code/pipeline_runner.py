#!/usr/bin/env python3
"""
Pipeline Runner — Claude Code CLI Agent Orchestrator

Each pipeline agent is executed by invoking the Claude Code CLI (`claude`)
with the system prompt, tools, task, and input data defined in its JSON config.

Usage:
    # Run the full pipeline on a firmware binary with IDA export
    python pipeline_runner.py /path/to/firmware --ida-export-dir /path/to/export_for_ai

    # Run a subset of phases
    python pipeline_runner.py /path/to/firmware --ida-export-dir /path/to/export --start-phase 3

    # Run with an existing IDA export (no re-export)
    python pipeline_runner.py /path/to/firmware --ida-export-dir /path/to/export --no-export

    # Validate + print pipeline graph only
    python pipeline_runner.py --graph

    # Dry run (print what would be executed without running)
    python pipeline_runner.py /path/to/firmware --ida-export-dir /path/to/export --dry-run
"""

import argparse
import base64
import concurrent.futures
import configparser
import copy
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from semantic_contracts import (
    _run_clang_reconstruction_check,
    _resolve_reconstruction_source_files,
    append_gate,
    build_contracts_from_state,
    merge_semantic_enrichments,
    recompute_gate_summary,
    run_compilation_gate,
    run_campaign_gate,
    run_discovery_gate,
    run_harness_gate,
    run_reconstruction_gate,
    resolve_firmware_state_model,
    run_slicing_gate,
    run_state_model_gate,
    update_contracts_from_reconstruction,
)
from spsc_extractor import (
    construct_original_spsc_artifacts,
    construct_reconstructed_spsc_artifacts,
    persist_symbolic_counterexamples,
)

# ── Configuration ──────────────────────────────────────────────────────────

PROJECT_ROOT = Path(__file__).parent
AGENTS_DIR = PROJECT_ROOT / "agents"
PROJECT_CONFIG = PROJECT_ROOT / "proj.conf"
CLAUDE_CMD = "claude"
WORK_DIR = Path.cwd()


# ── Helpers ────────────────────────────────────────────────────────────────

def load_json(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_project_config() -> configparser.ConfigParser:
    config = configparser.ConfigParser()
    config.read(PROJECT_CONFIG)
    return config


def _config_value(section: str, key: str, default: str = "") -> str:
    config = load_project_config()
    if not config.has_section(section):
        return default
    value = config.get(section, key, fallback=default)
    return os.path.expandvars(str(value or "").strip())


def _resolve_path(raw: str) -> str:
    if not raw:
        return ""
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return str(path.resolve())


def resolve_claude_cmd(cli_value: Optional[str] = None) -> str:
    return (
        cli_value
        or os.environ.get("CLAUDE_CMD")
        or _config_value("CLAUDE", "CMD")
        or _config_value("CLAUDE", "CLI_PATH")
        or "claude"
    )


def resolve_claude_permission_mode() -> str:
    mode = (
        os.environ.get("CLAUDE_PERMISSION_MODE")
        or _config_value("CLAUDE", "PERMISSION_MODE", "acceptEdits")
    ).strip()
    allowed = {"acceptEdits", "auto", "bypassPermissions", "default", "dontAsk", "plan"}
    return mode if mode in allowed else "acceptEdits"


def resolve_claude_allowed_tools() -> List[str]:
    raw = os.environ.get("CLAUDE_ALLOWED_TOOLS") or _config_value("CLAUDE", "ALLOWED_TOOLS", "")
    return [item.strip() for item in raw.split(",") if item.strip()]

#TODO: the model name should refer to the config file
def resolve_claude_model(agent_config: Optional[Dict[str, Any]] = None) -> str:
    agent_config = agent_config or {}
    llm = agent_config.get("llm") if isinstance(agent_config.get("llm"), dict) else {}
    return (
        os.environ.get("CLAUDE_MODEL")
        or _config_value("CLAUDE", "MODEL")
        or _config_value("LLM", "MODEL")
        or str(llm.get("model_hint") or "")
    ).strip()


def effective_claude_permission_mode() -> str:
    mode = resolve_claude_permission_mode()
    if mode == "bypassPermissions" and hasattr(os, "geteuid") and os.geteuid() == 0:
        return "acceptEdits"
    return mode



def resolve_ida_path(cli_value: Optional[str] = None) -> str:
    raw = (
        cli_value
        or os.environ.get("IDA_NO_MCP_IDA_PATH")
        or os.environ.get("IDAT_PATH")
        or os.environ.get("IDA_PATH")
        or _config_value("IDA_NO_MCP", "IDA_PATH")
    )
    if raw:
        return _resolve_path(raw)
    for name in ("idat64", "idat", "ida64", "ida"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def resolve_ida_script_path() -> str:
    raw = _config_value("IDA_NO_MCP", "SCRIPT_PATH", "./third_party/IDA-NO-MCP/INP.py")
    return _resolve_path(raw)


def resolve_default_export_dir(target_binary: str) -> str:
    configured = os.environ.get("FIRMFUZZ_IDA_NO_MCP_EXPORT_DIR") or _config_value("IDA_NO_MCP", "EXPORT_DIR")
    if configured:
        return _resolve_path(configured)
    root = _config_value("IDA_NO_MCP", "EXPORT_ROOT", "./fuzz_outputs/ida_no_mcp_exports")
    root_path = Path(_resolve_path(root))
    return str((root_path / f"{Path(target_binary).name}_export_for_ai").resolve())


def _config_bool(section: str, key: str, default: bool = False) -> bool:
    value = _config_value(section, key, str(default)).lower()
    return value in {"1", "true", "yes", "y", "on"}


def _config_int(section: str, key: str, default: int) -> int:
    env_value = os.environ.get(f"{section}_{key}")
    try:
        return int(env_value if env_value not in (None, "") else _config_value(section, key, str(default)))
    except ValueError:
        return default


def load_pipeline_config() -> Dict[str, Any]:
    return load_json(AGENTS_DIR / "pipeline.json")


def load_agent_config(agent_id: str) -> Dict[str, Any]:
    # Map agent_id to filename: agent1_entry_identifier -> agent1.json
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        if path.name == "pipeline.json":
            continue
        cfg = load_json(path)
        if cfg.get("agent_id") == agent_id:
            return cfg
    raise ValueError(f"Agent config not found for: {agent_id}")


def validate_output(output: Dict[str, Any], schema: Dict[str, Any]) -> List[str]:
    """Basic JSON Schema validation against output_schema."""
    errors = []
    required = schema.get("required", [])
    for field in required:
        if field not in output:
            errors.append(f"Missing required output field: {field}")
    # Check enum constraints on top-level fields
    for key, spec in schema.get("properties", {}).items():
        if key in output and "enum" in spec:
            if output[key] not in spec["enum"]:
                errors.append(f"Field '{key}' has invalid value '{output[key]}'; expected one of {spec['enum']}")
    return errors


def _json_required_keys(schema: Dict[str, Any]) -> List[str]:
    return [str(item) for item in schema.get("required") or [] if str(item).strip()]


def _json_preferred_keys(agent_id: str) -> List[str]:
    """Top-level keys that disambiguate permissive/nested agent JSON objects."""
    if agent_id == "agent5_fuzzer_generator":
        return [
            "fuzzer_driver",
            "harness_seed_abi",
            "env_shim_report",
            "hook_rewrite_report",
            "filesystem_sandbox_report",
        ]
    return []


def extract_json_from_text_with_metadata(
    text: str,
    required_keys: Optional[Iterable[str]] = None,
    preferred_keys: Optional[Iterable[str]] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Extract a JSON object from LLM output and describe how it was recovered.

    The extractor is intentionally tolerant because LLMs often wrap otherwise
    valid JSON in prose or Markdown fences. Callers still decide whether schema
    failures are acceptable.
    """
    raw = text or ""
    stripped = raw.strip()
    required = {str(item) for item in required_keys or [] if str(item).strip()}
    preferred = {str(item) for item in preferred_keys or [] if str(item).strip()}
    candidates: List[Dict[str, Any]] = []

    def add_candidate(method: str, candidate_text: str, start: int, end: int) -> None:
        try:
            parsed = json.loads(candidate_text.strip())
        except (json.JSONDecodeError, ValueError, TypeError):
            return
        if isinstance(parsed, dict):
            candidates.append({
                "method": method,
                "object": parsed,
                "start": start,
                "end": end,
                "required_key_count": len(required.intersection(parsed)),
                "has_all_required_keys": required.issubset(parsed) if required else False,
                "preferred_key_count": len(preferred.intersection(parsed)),
                "has_all_preferred_keys": preferred.issubset(parsed) if preferred else False,
            })

    if stripped:
        add_candidate("exact_json", stripped, raw.find(stripped), raw.find(stripped) + len(stripped))

    for match in re.finditer(r"```(?:json)?\s*(.*?)```", raw, re.DOTALL | re.IGNORECASE):
        add_candidate("markdown_fenced_json", match.group(1), match.start(1), match.end(1))

    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", raw):
        start = match.start()
        try:
            parsed, end_offset = decoder.raw_decode(raw[start:])
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed, dict):
            candidates.append({
                "method": "brace_balanced_scan",
                "object": parsed,
                "start": start,
                "end": start + end_offset,
                "required_key_count": len(required.intersection(parsed)),
                "has_all_required_keys": required.issubset(parsed) if required else False,
                "preferred_key_count": len(preferred.intersection(parsed)),
                "has_all_preferred_keys": preferred.issubset(parsed) if preferred else False,
            })

    selected: Optional[Dict[str, Any]] = None
    def candidate_priority(item: Dict[str, Any]) -> Tuple[int, int, int, int]:
        """Prefer schema-complete objects, then agent-specific top-level keys.

        Some agent outputs contain nested JSON objects with a permissive
        required field such as "status".  For Agent5, the nested
        harness_seed_abi.status object must not beat the top-level harness
        metadata object.  The final start offset tie-break keeps the historical
        "last required-key candidate" behavior when no preferred keys exist.
        """
        return (
            int(item.get("required_key_count") or 0),
            int(item.get("preferred_key_count") or 0),
            1 if item.get("has_all_preferred_keys") else 0,
            int(item.get("start") or 0),
        )

    if required:
        full_matches = [item for item in candidates if item.get("has_all_required_keys")]
        if full_matches:
            selected = max(full_matches, key=candidate_priority)
        elif candidates:
            selected = max(candidates, key=candidate_priority)
    elif candidates:
        if preferred:
            selected = max(candidates, key=candidate_priority)
        else:
            exact = next((item for item in candidates if item.get("method") == "exact_json"), None)
            selected = exact or candidates[0]

    if not selected:
        return None, {
            "raw_output_json_recovered": False,
            "raw_output_had_non_json_text": bool(stripped),
            "json_recovery_method": "none",
            "candidate_count": len(candidates),
        }

    selected_text = raw[int(selected.get("start") or 0): int(selected.get("end") or 0)]
    method = str(selected.get("method") or "unknown")
    had_non_json_text = method != "exact_json" or stripped != selected_text.strip()
    return copy.deepcopy(selected.get("object") or {}), {
        "raw_output_json_recovered": method != "exact_json",
        "raw_output_had_non_json_text": had_non_json_text,
        "json_recovery_method": method,
        "candidate_count": len(candidates),
        "selected_required_key_count": int(selected.get("required_key_count") or 0),
        "selected_has_all_required_keys": bool(selected.get("has_all_required_keys")),
        "selected_preferred_key_count": int(selected.get("preferred_key_count") or 0),
        "selected_has_all_preferred_keys": bool(selected.get("has_all_preferred_keys")),
    }


def extract_json_from_text(text: str) -> Optional[Dict[str, Any]]:
    """Extract JSON object from LLM text output (handles markdown fences)."""
    parsed, _meta = extract_json_from_text_with_metadata(text)
    return parsed


def _normalize_agent4_status(value: Any) -> str:
    status = str(value or "").strip().lower()
    aliases = {
        "completed": "success",
        "complete": "success",
        "ok": "success",
        "done": "success",
        "passed": "success",
        "pass": "success",
    }
    return aliases.get(status, status)


AGENT4_SELF_REPORT_FIELDS = {
    "fidelity",
    "semantic_gap",
    "campaign_eligible",
    "fuzz_ready",
    "critical_semantic_stubs",
    "missing_critical_helpers",
    "source_to_sink_complete",
    "reconstruction_fidelity",
    "llm_reconstruction_fidelity",
    "compile_syntax_status",
    "compile_link_status",
}


def _pop_agent4_self_report(output: Dict[str, Any]) -> Dict[str, Any]:
    ignored: Dict[str, Any] = {}
    for field in sorted(AGENT4_SELF_REPORT_FIELDS):
        if field in output:
            ignored[field] = output.pop(field)
    if ignored:
        output["agent4_self_report_ignored"] = ignored
    return ignored


def _normalize_agent4_output_for_schema(
    parsed: Dict[str, Any],
    input_data: Dict[str, Any],
    parse_meta: Dict[str, Any],
    validation_errors: Optional[List[str]] = None,
) -> Dict[str, Any]:
    output = copy.deepcopy(parsed) if isinstance(parsed, dict) else {}
    _pop_agent4_self_report(output)
    output["status"] = _normalize_agent4_status(output.get("status"))
    if output.get("status") not in {"success", "failed", "error", "semantic_gap"}:
        output["status"] = "success" if output.get("source_files") else "semantic_gap"
    if not output.get("output_dir") and input_data.get("output_dir"):
        output["output_dir"] = str(input_data.get("output_dir"))
    if "source_files" in output and not isinstance(output.get("source_files"), list):
        output["source_files"] = [str(output.get("source_files"))]
    output.setdefault("source_files", [])
    if not output.get("entry_function"):
        selected = input_data.get("selected_contract") if isinstance(input_data.get("selected_contract"), dict) else {}
        output["entry_function"] = str(selected.get("entry", {}).get("name") if isinstance(selected.get("entry"), dict) else selected.get("entry") or input_data.get("entry_function") or "")
    if not output.get("selected_contract_id"):
        selected = input_data.get("selected_contract") if isinstance(input_data.get("selected_contract"), dict) else {}
        output["selected_contract_id"] = str(selected.get("contract_id") or input_data.get("selected_contract_id") or "")
    output["raw_output_parse_status"] = copy.deepcopy(parse_meta)
    output["raw_output_json_recovered"] = bool(parse_meta.get("raw_output_json_recovered"))
    output["raw_output_had_non_json_text"] = bool(parse_meta.get("raw_output_had_non_json_text"))
    output["json_recovery_method"] = str(parse_meta.get("json_recovery_method") or "")
    if validation_errors:
        output["raw_output_schema_invalid"] = True
        output["schema_validation_errors"] = list(validation_errors)
    return output


def sanitize_filename(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", s)[:64]


# ── Claude Code CLI Invocation ─────────────────────────────────────────────

def call_claude_agent(
    agent_config: Dict[str, Any],
    task_prompt: str,
    input_data: Dict[str, Any],
    phase_dir: Path,
    timeout_seconds: int = 300,
    verbose: bool = False,
) -> Tuple[bool, Dict[str, Any], str]:
    """
    Invoke Claude Code CLI for one agent.

    Args:
        agent_config: Agent JSON configuration
        task_prompt: Specific task for this agent
        input_data: Structured input to pass to the agent
        phase_dir: Directory for phase artifacts
        timeout_seconds: Max execution time
        verbose: Print detailed logs

    Returns:
        (success, output_dict, raw_output_text)
    """
    agent_id = agent_config["agent_id"]
    agent_name = agent_config["name"]
    input_schema = agent_config.get("input_schema", {})
    output_schema = agent_config.get("output_schema", {})

    full_prompt, input_json = build_claude_prompt(agent_config, task_prompt, input_data)

    # Write prompt to temp file for debugging
    prompt_path = phase_dir / f"{agent_id}_prompt.txt"
    prompt_path.write_text(full_prompt, encoding="utf-8")

    # Write input data snapshot
    input_path = phase_dir / f"{agent_id}_input_compact.json"
    input_path.write_text(input_json, encoding="utf-8")
    # Keep the legacy filename for existing debug workflows.
    legacy_input_path = phase_dir / f"{agent_id}_input.json"
    legacy_input_path.write_text(input_json, encoding="utf-8")

    max_prompt_chars = _config_int("PIPELINE", "CLAUDE_MAX_PROMPT_CHARS", 300000)
    report = build_prompt_budget_report(agent_id, input_data, input_json, full_prompt, max_prompt_chars)
    (phase_dir / "prompt_budget_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    if report["prompt_chars"] > max_prompt_chars:
        return False, {
            "error": (
                f"Prompt too long after compaction: {report['prompt_chars']} chars "
                f"> limit {max_prompt_chars}"
            ),
            "prompt_budget_report": report,
        }, ""

    # Build claude command. Long Agent4 prompts can exceed ARG_MAX if passed
    # as argv, so large prompts are sent through stdin to `claude -p`.
    prompt_via_stdin = True
    cmd = [
        CLAUDE_CMD,
        "-p",
        "--permission-mode",
        effective_claude_permission_mode(),
        "--add-dir",
        str(PROJECT_ROOT),
    ]
    model = resolve_claude_model(agent_config)
    if model:
        cmd.extend(["--model", model])
    allowed_tools = resolve_claude_allowed_tools()
    if allowed_tools:
        cmd.extend(["--allowedTools", ",".join(allowed_tools)])
    if not prompt_via_stdin:
        cmd.append(full_prompt)

    if verbose:
        print(f"\n  [CMD] {' '.join(str(c) for c in cmd[:2])} ...")
        print(f"  [PROMPT] Written to: {prompt_path}")
        if prompt_via_stdin:
            print("  [PROMPT] Passing long prompt through stdin.")

    # Execute
    start_time = time.time()
    try:
        result = subprocess.run(
            cmd,
            input=full_prompt if prompt_via_stdin else None,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env={**os.environ, "CLAUDE_CODE_HEADLESS": "1"},
        )
        elapsed = time.time() - start_time
        raw_output = result.stdout or ""
        stderr_output = result.stderr or ""

        # Save raw output
        output_path = phase_dir / f"{agent_id}_raw_output.txt"
        output_path.write_text(raw_output, encoding="utf-8")

        if stderr_output:
            stderr_path = phase_dir / f"{agent_id}_stderr.log"
            stderr_path.write_text(stderr_output, encoding="utf-8")

        if verbose:
            print(f"  [DONE] {elapsed:.1f}s, return code: {result.returncode}")
            if stderr_output[:500]:
                print(f"  [STDERR] {stderr_output[:500]}")

        if result.returncode != 0:
            return False, {"error": f"Claude CLI returned code {result.returncode}", "stderr": stderr_output[:2000]}, raw_output

        # Extract structured JSON from output
        parsed, parse_meta = extract_json_from_text_with_metadata(
            raw_output,
            required_keys=_json_required_keys(output_schema),
            preferred_keys=_json_preferred_keys(agent_id),
        )

        if not parsed:
            recovered = recover_agent_output_from_artifacts(
                agent_id,
                raw_output,
                input_data,
                phase_dir,
                parsed_output=None,
                schema_validation_errors=[],
                raw_output_parse_status=parse_meta,
            )
            if recovered:
                return True, recovered, raw_output
            return False, {"error": "Failed to extract JSON from Claude output", "raw_preview": raw_output[:1000]}, raw_output

        # Validate against output schema
        validation_errors = validate_output(parsed, output_schema)
        if agent_id == "agent4_decompiler":
            parsed = _normalize_agent4_output_for_schema(
                parsed,
                input_data,
                parse_meta,
                validation_errors if validation_errors else None,
            )
            retry_errors = validate_output(parsed, output_schema)
            if not retry_errors:
                return True, parsed, raw_output
            recovered = recover_agent_output_from_artifacts(
                agent_id,
                raw_output,
                input_data,
                phase_dir,
                parsed_output=parsed,
                schema_validation_errors=retry_errors,
                raw_output_parse_status=parse_meta,
            )
            if recovered:
                return True, recovered, raw_output
            validation_errors = retry_errors
        else:
            parsed["raw_output_parse_status"] = copy.deepcopy(parse_meta)
        if validation_errors:
            return False, {
                "error": "Output validation failed",
                "validation_errors": validation_errors,
                "parsed_output": parsed,
            }, raw_output

        return True, parsed, raw_output

    except subprocess.TimeoutExpired:
        return False, {
            "error_type": "timeout",
            "error": f"Agent timed out after {timeout_seconds}s",
            "timeout_seconds": timeout_seconds,
        }, ""
    except FileNotFoundError:
        return False, {"error": f"Claude CLI not found at '{CLAUDE_CMD}'. Install with: npm install -g @anthropic-ai/claude-code"}, ""
    except Exception as e:
        return False, {"error": f"Execution error: {e}"}, ""


def build_claude_prompt(
    agent_config: Dict[str, Any],
    task_prompt: str,
    input_data: Dict[str, Any],
) -> Tuple[str, str]:
    agent_id = agent_config["agent_id"]
    agent_name = agent_config["name"]
    system_prompt = agent_config.get("system_prompt", "")
    output_contract = agent_config.get("prompt_output_contract") or agent_config.get("output_schema", {})
    input_json = json.dumps(input_data, indent=2, ensure_ascii=False)
    json_only_instruction = ""
    if agent_id == "agent4_decompiler":
        json_only_instruction = """

AGENT4 JSON-ONLY OUTPUT RULE:
- After writing source files, output exactly one JSON object and nothing else.
- Do not output explanations, Markdown fences, headings, summaries, notes, or prose.
- The first output character must be `{` and the last output character must be `}`.
- `status` must be exactly one of: `success`, `failed`, `error`, `semantic_gap`.
- Put any notes inside JSON fields; never write text outside JSON.
"""
    full_prompt = f"""You are {agent_name}. {system_prompt}

─── TASK ──────────────────────────────────────────
{task_prompt}

─── STRUCTURED INPUT ──────────────────────────────
```json
{input_json}
```

─── INSTRUCTIONS ──────────────────────────────────
Process the structured input according to your role and system prompt.
Output ONLY valid JSON matching this schema:
```json
{json.dumps(output_contract, indent=2, ensure_ascii=False)}
```
{json_only_instruction}

Write any required artifacts first. Then begin your response with the JSON output. Do NOT include any explanatory text outside the JSON.
"""
    return full_prompt, input_json


def build_prompt_budget_report(
    agent_id: str,
    input_data: Dict[str, Any],
    input_json: str,
    full_prompt: str,
    max_prompt_chars: int,
) -> Dict[str, Any]:
    field_sizes = {}
    for key, value in input_data.items():
        try:
            field_sizes[key] = len(json.dumps(value, ensure_ascii=False))
        except (TypeError, ValueError):
            field_sizes[key] = len(str(value))
    return {
        "agent_id": agent_id,
        "prompt_chars": len(full_prompt),
        "input_chars": len(input_json),
        "max_prompt_chars": max_prompt_chars,
        "candidate_count": len(input_data.get("analysis_candidates") or []),
        "field_sizes": dict(sorted(field_sizes.items(), key=lambda item: item[1], reverse=True)),
        "truncated_fields": input_data.get("truncated_fields", []),
    }


def recover_agent_output_from_artifacts(
    agent_id: str,
    raw_output: str,
    input_data: Dict[str, Any],
    phase_dir: Path,
    parsed_output: Optional[Dict[str, Any]] = None,
    schema_validation_errors: Optional[List[str]] = None,
    raw_output_parse_status: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Recover structured output when an agent wrote files but not JSON."""
    if agent_id == "agent4_decompiler":
        parsed = copy.deepcopy(parsed_output) if isinstance(parsed_output, dict) else {}
        output_dir = Path(str(parsed.get("output_dir") or input_data.get("output_dir") or phase_dir)).expanduser()
        roots: List[Path] = []
        for root in (output_dir, phase_dir):
            try:
                resolved = root.resolve()
            except OSError:
                continue
            if resolved not in roots:
                roots.append(resolved)

        def under_allowed_root(path: Path) -> bool:
            try:
                resolved = path.resolve()
            except OSError:
                return False
            for root in roots:
                try:
                    resolved.relative_to(root)
                    return True
                except ValueError:
                    continue
            return False

        candidates: List[Path] = []

        def add_candidate(raw: Any) -> None:
            raw_text = str(raw or "").strip().strip("`'\"")
            if not raw_text or not raw_text.endswith((".c", ".h")):
                return
            path = Path(raw_text).expanduser()
            if path.is_absolute():
                candidates.append(path)
            else:
                candidates.extend([output_dir / path, phase_dir / path])

        for raw in parsed.get("source_files") or []:
            add_candidate(raw)
        for match in re.finditer(r"([A-Za-z0-9_./~:-]+\.(?:c|h))", raw_output or ""):
            add_candidate(match.group(1))
        if output_dir.exists() and output_dir.is_dir():
            for pattern in ("*.c", "*.h"):
                candidates.extend(sorted(output_dir.glob(pattern)))

        resolved_sources: List[str] = []
        seen: set = set()
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.exists() or not resolved.is_file() or not under_allowed_root(resolved):
                continue
            key = str(resolved)
            if key in seen:
                continue
            seen.add(key)
            resolved_sources.append(key)

        if not resolved_sources:
            return {}

        recovered = parsed
        _pop_agent4_self_report(recovered)
        recovered["status"] = _normalize_agent4_status(recovered.get("status"))
        if recovered.get("status") not in {"success", "failed", "error", "semantic_gap"}:
            recovered["status"] = "success"
        recovered["source_files"] = resolved_sources
        recovered.setdefault("output_dir", str(output_dir))
        if not recovered.get("entry_function"):
            selected = input_data.get("selected_contract") if isinstance(input_data.get("selected_contract"), dict) else {}
            recovered["entry_function"] = str(
                selected.get("entry", {}).get("name")
                if isinstance(selected.get("entry"), dict)
                else selected.get("entry")
                or input_data.get("entry_function")
                or ""
            )
        if not recovered.get("selected_contract_id"):
            selected = input_data.get("selected_contract") if isinstance(input_data.get("selected_contract"), dict) else {}
            recovered["selected_contract_id"] = str(selected.get("contract_id") or input_data.get("selected_contract_id") or "")
        recovered["recovered_from_artifact"] = True
        recovered["recovered_from_raw_output"] = True
        recovered["raw_output_schema_invalid"] = bool(schema_validation_errors)
        recovered["schema_validation_errors"] = list(schema_validation_errors or [])
        recovered["raw_output_parse_status"] = copy.deepcopy(raw_output_parse_status or {})
        recovered["raw_output_json_recovered"] = bool((raw_output_parse_status or {}).get("raw_output_json_recovered"))
        recovered["raw_output_had_non_json_text"] = bool(
            (raw_output_parse_status or {}).get("raw_output_had_non_json_text")
        )
        recovered["json_recovery_method"] = str((raw_output_parse_status or {}).get("json_recovery_method") or "")
        return recovered

    if agent_id != "agent5_fuzzer_generator":
        return {}

    candidates: List[Path] = []
    for match in re.findall(r"`([^`]+_fuzzer\.c)`|\b([^\s`]+_fuzzer\.c)\b", raw_output or ""):
        raw = next((m for m in match if m), "")
        if not raw:
            continue
        path = Path(raw).expanduser()
        if path.is_absolute():
            candidates.append(path)
        else:
            output_dir = Path(str(input_data.get("output_dir") or ".")).expanduser()
            candidates.extend([output_dir / path, phase_dir / path, PROJECT_ROOT / path])

    entry = str(input_data.get("entry_function") or "target").strip() or "target"
    output_dir = Path(str(input_data.get("output_dir") or ".")).expanduser()
    candidates.extend([
        output_dir / f"{sanitize_filename(entry)}_fuzzer.c",
        phase_dir / f"{sanitize_filename(entry)}_fuzzer.c",
    ])

    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return {
                "status": "success",
                "fuzzer_driver": str(candidate.resolve()),
                "source_files": input_data.get("source_files", []),
                "semantic_contracts": input_data.get("semantic_contracts", []),
                "selected_contract": input_data.get("selected_contract", {}),
                "firmware_state_model": input_data.get("firmware_state_model", {}),
                "recovered_from_artifact": True,
            }
    return {}


HOOK_SINK_SPECS = {
    "command_injection": {
        "system": "sink_hook_system",
        "popen": "sink_hook_popen",
        "execve": "sink_hook_execve",
        "execvp": "sink_hook_execvp",
        "execl": "sink_hook_execl",
        "execlp": "sink_hook_execlp",
        "posix_spawn": "sink_hook_posix_spawn",
    },
    "path_traversal": {
        "open": "sink_hook_open",
        "fopen": "sink_hook_fopen",
        "unlink": "sink_hook_unlink",
        "rename": "sink_hook_rename",
        "stat": "sink_hook_stat",
    },
    "arbitrary_file_access": {
        "open": "sink_hook_open",
        "fopen": "sink_hook_fopen",
        "stat": "sink_hook_stat",
    },
    "arbitrary_file_write": {
        "open": "sink_hook_open",
        "fopen": "sink_hook_fopen",
        "unlink": "sink_hook_unlink",
        "rename": "sink_hook_rename",
    },
    "config_tampering": {
        "nvram_set": "sink_hook_nvram_set",
        "uci_set": "sink_hook_uci_set",
        "config_set": "sink_hook_config_set",
    },
    "ssrf_network_side_effect": {
        "connect": "sink_hook_connect",
        "sendto": "sink_hook_sendto",
    },
    "format_string": {
        "printf": "sink_hook_printf",
        "fprintf": "sink_hook_fprintf",
        "syslog": "sink_hook_syslog",
    },
    "memory_corruption": {
        "strcpy": "sink_hook_strcpy",
        "strcat": "sink_hook_strcat",
        "memcpy": "sink_hook_memcpy",
        "memmove": "sink_hook_memmove",
        "gets": "sink_hook_gets",
        "strncpy": "sink_hook_strncpy",
        "strncat": "sink_hook_strncat",
        "sprintf": "sink_hook_sprintf",
        "vsprintf": "sink_hook_vsprintf",
        "sscanf": "sink_hook_sscanf",
    },
}

HARD_HOOK_CLASSES = {
    "command_injection",
    "path_traversal",
    "arbitrary_file_access",
    "arbitrary_file_write",
    "config_tampering",
    "ssrf_network_side_effect",
    "memory_corruption",
}

FORMAT_WRAPPER_SINKS = {
    "printf",
    "fprintf",
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
    "syslog",
    "vsyslog",
    "sscanf",
}

EXECUTION_SINK_PRIORITY = [
    "system",
    "popen",
    "execve",
    "execvp",
    "execl",
    "execlp",
    "posix_spawn",
]


def _hook_classes_from_model_and_contract(
    state_model: Dict[str, Any], selected_contract: Dict[str, Any]
) -> List[str]:
    classes: List[str] = []
    model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    for cls in model.get("classes") or []:
        if str(cls) not in classes:
            classes.append(str(cls))
    for observation in state_model.get("sink_observation", []) if isinstance(state_model.get("sink_observation"), list) else []:
        if isinstance(observation, dict) and observation.get("vulnerability_class"):
            cls = str(observation["vulnerability_class"])
            if cls not in classes:
                classes.append(cls)
    sink_obj = selected_contract.get("sink") if isinstance(selected_contract.get("sink"), dict) else {}
    for cls in sink_obj.get("vulnerability_classes") or []:
        if str(cls) not in classes:
            classes.append(str(cls))
    return classes


def _hard_hook_required(classes: List[str]) -> bool:
    return bool(set(classes).intersection(HARD_HOOK_CLASSES))


def _mask_c_comments_and_strings(text: str) -> str:
    """Return text with comments and string/char literals blanked out."""
    chars = list(text)
    i = 0
    state = "code"
    while i < len(chars):
        c = chars[i]
        nxt = chars[i + 1] if i + 1 < len(chars) else ""
        if state == "code":
            if c == "/" and nxt == "/":
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "line_comment"
                continue
            if c == "/" and nxt == "*":
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "block_comment"
                continue
            if c == '"':
                chars[i] = " "
                i += 1
                state = "string"
                continue
            if c == "'":
                chars[i] = " "
                i += 1
                state = "char"
                continue
        elif state == "line_comment":
            if c == "\n":
                state = "code"
            else:
                chars[i] = " "
        elif state == "block_comment":
            if c == "*" and nxt == "/":
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "code"
                continue
            chars[i] = " " if c != "\n" else "\n"
        elif state == "string":
            if c == "\\" and i + 1 < len(chars):
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if c == '"':
                state = "code"
            chars[i] = " " if c != "\n" else "\n"
        elif state == "char":
            if c == "\\" and i + 1 < len(chars):
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if c == "'":
                state = "code"
            chars[i] = " " if c != "\n" else "\n"
        i += 1
    return "".join(chars)


def _required_hook_sinks(state_model: Dict[str, Any], selected_contract: Dict[str, Any]) -> Dict[str, str]:
    classes = _hook_classes_from_model_and_contract(state_model, selected_contract)
    model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    replacements: Dict[str, str] = {}
    for cls in classes:
        replacements.update(HOOK_SINK_SPECS.get(cls, {}))
    effective_sink = str(model.get("effective_sink") or "").strip()
    if effective_sink:
        for cls, specs in HOOK_SINK_SPECS.items():
            if effective_sink in specs:
                replacements[effective_sink] = specs[effective_sink]
                if cls not in classes:
                    classes.append(cls)
                break
    sink_name = _contract_name(selected_contract.get("sink")).strip()
    for priority_sink in (effective_sink, sink_name):
        if priority_sink in replacements:
            replacements = {priority_sink: replacements[priority_sink], **replacements}
    return replacements


def _rewrite_c_calls(text: str, replacements: Dict[str, str]) -> Tuple[str, List[Dict[str, Any]]]:
    masked = _mask_c_comments_and_strings(text)
    matches: List[Tuple[int, int, str, str]] = []
    for original, hook in replacements.items():
        if not original or not hook:
            continue
        pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(original)}\s*\(")
        for match in pattern.finditer(masked):
            call_text = match.group(0)
            matches.append((match.start(), match.start() + len(original), original, hook))
    matches.sort(key=lambda item: item[0])
    if not matches:
        return text, []
    out: List[str] = []
    rewrites: List[Dict[str, Any]] = []
    cursor = 0
    for start, end, original, hook in matches:
        if start < cursor:
            continue
        line_no = text.count("\n", 0, start) + 1
        out.append(text[cursor:start])
        out.append(hook)
        rewrites.append({"original_sink": original, "hook": hook, "line": line_no})
        cursor = end
    out.append(text[cursor:])
    return "".join(out), rewrites


def _is_probable_c_declaration_or_definition(masked: str, call_start: int) -> bool:
    line_start = masked.rfind("\n", 0, call_start) + 1
    prefix = masked[line_start:call_start].strip()
    return bool(re.search(r"\b(static|extern|inline|int|void|FILE|ssize_t|pid_t|char|long|short|unsigned|signed)\b", prefix))


def _scan_direct_sink_calls_in_paths(paths: List[Path], replacements: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for path in paths:
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        masked = _mask_c_comments_and_strings(text)
        for sink, hook in replacements.items():
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(sink)}\s*\(")
            for match in pattern.finditer(masked):
                if _is_probable_c_declaration_or_definition(masked, match.start()):
                    continue
                findings.append(
                    {
                        "file": str(path),
                        "line": masked.count("\n", 0, match.start()) + 1,
                        "sink": sink,
                        "expected_hook": hook,
                    }
                )
    return findings


def _scan_existing_hook_calls_in_paths(
    paths: List[Path], replacements: Dict[str, str]
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for path in paths:
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        masked = _mask_c_comments_and_strings(text)
        for sink, hook in replacements.items():
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(hook)}\s*\(")
            for match in pattern.finditer(masked):
                if _is_probable_c_declaration_or_definition(masked, match.start()):
                    continue
                findings.append(
                    {
                        "file": str(path),
                        "line": masked.count("\n", 0, match.start()) + 1,
                        "original_sink": sink,
                        "hook": hook,
                    }
                )
    return findings


def _static_sink_observation_findings(driver_text: str) -> List[Dict[str, Any]]:
    """Detect per-testcase fixed JSON sink observations that bypass hook evidence."""
    findings: List[Dict[str, Any]] = []
    for match in re.finditer(r'\bfputs\s*\(\s*"[^"]*(?:sink|vulnerability_class)[^"]*"', driver_text, flags=re.S):
        literal = match.group(0)
        if "argument_sample" not in literal and "input_digest" not in literal and "testcase_sha1" in literal:
            findings.append({"line": driver_text.count("\n", 0, match.start()) + 1, "kind": "fixed_fputs_sink_observation"})
    for match in re.finditer(r'\bfprintf\s*\([^;]*FIRMFUZZ_SINK_REPORT[^;]*"(?:[^"\\]|\\.)*(?:sink|vulnerability_class)', driver_text, flags=re.S):
        findings.append({"line": driver_text.count("\n", 0, match.start()) + 1, "kind": "fixed_fprintf_sink_observation"})
    return findings


def _insert_runtime_header_include(text: str, header_path: Path, header_basename: str) -> str:
    include_line = f'#include "{str(header_path)}"'
    if include_line in text:
        return text
    existing_include = re.compile(
        rf'^[ \t]*#\s*include\s+["<][^"\n<>]*{re.escape(header_basename)}[">][ \t]*$',
        flags=re.M,
    )
    if existing_include.search(text):
        return existing_include.sub(include_line, text)
    lines = text.splitlines()
    insert_at = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("#include") or stripped.startswith("#define") or stripped == "":
            insert_at = idx + 1
            continue
        if stripped.startswith("/*") or stripped.startswith("*") or stripped.startswith("//"):
            insert_at = idx + 1
            continue
        break
    lines.insert(insert_at, include_line)
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _insert_hook_header_include(text: str, header_path: Path) -> str:
    return _insert_runtime_header_include(text, header_path, "firmfuzz_sink_hooks.h")


def _inject_current_input_into_driver(text: str) -> Tuple[str, bool]:
    """Expose the active libFuzzer testcase bytes to sink hooks."""
    if "firmfuzz_set_current_input(" in text:
        return text, True
    pattern = re.compile(
        r"(int\s+LLVMFuzzerTestOneInput\s*\(\s*"
        r"(?:const\s+)?(?:uint8_t|unsigned\s+char)\s*\*?\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*"
        r"size_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\{)"
    )

    def repl(match: re.Match) -> str:
        data_name = match.group(2)
        size_name = match.group(3)
        return f"{match.group(1)}\n    firmfuzz_set_current_input((const unsigned char *){data_name}, {size_name});"

    rewritten, count = pattern.subn(repl, text, count=1)
    return rewritten, bool(count)


def _hook_runtime_header() -> str:
    return r'''#ifndef FIRMFUZZ_SINK_HOOKS_H
#define FIRMFUZZ_SINK_HOOKS_H

#include <stdio.h>
#include <stddef.h>
#include <stdarg.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <spawn.h>

void firmfuzz_set_current_input(const unsigned char *data, size_t size);
int sink_hook_system(const char *command);
FILE *sink_hook_popen(const char *command, const char *type);
int sink_hook_execve(const char *path, char *const argv[], char *const envp[]);
int sink_hook_execvp(const char *file, char *const argv[]);
int sink_hook_execl(const char *path, const char *arg, ...);
int sink_hook_execlp(const char *file, const char *arg, ...);
int sink_hook_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[]);
int sink_hook_open(const char *pathname, int flags, ...);
FILE *sink_hook_fopen(const char *pathname, const char *mode);
int sink_hook_unlink(const char *pathname);
int sink_hook_rename(const char *oldpath, const char *newpath);
int sink_hook_stat(const char *pathname, struct stat *statbuf);
int sink_hook_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
ssize_t sink_hook_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen);
int sink_hook_printf(const char *format, ...);
int sink_hook_fprintf(FILE *stream, const char *format, ...);
void sink_hook_syslog(int priority, const char *format, ...);
int sink_hook_nvram_set(const char *key, const char *value);
int sink_hook_uci_set(const char *key, const char *value);
int sink_hook_config_set(const char *key, const char *value);
int sink_hook_strcpy(char *dst, const char *src);
int sink_hook_strcat(char *dst, const char *src);
int sink_hook_memcpy(void *dst, const void *src, size_t n);
int sink_hook_memmove(void *dst, const void *src, size_t n);
char *sink_hook_gets(char *s);
char *sink_hook_strncpy(char *dst, const char *src, size_t n);
char *sink_hook_strncat(char *dst, const char *src, size_t n);
int sink_hook_sprintf(char *str, const char *format, ...);
int sink_hook_vsprintf(char *str, const char *format, va_list ap);
int sink_hook_sscanf(const char *str, const char *format, ...);

#endif
'''


def _hook_runtime_source(contract_id: str) -> str:
    escaped_contract = contract_id.replace("\\", "\\\\").replace('"', '\\"')
    return f'''#include "firmfuzz_sink_hooks.h"
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FIRMFUZZ_DEFAULT_MAX_RECORDS 64
#define FIRMFUZZ_DEFAULT_MAX_SAMPLE_BYTES 1024
#define FIRMFUZZ_MAX_UNIQUE_RECORDS 4096

static unsigned long firmfuzz_record_count = 0;
static unsigned long firmfuzz_seen_count = 0;
static unsigned long firmfuzz_seen_hashes[FIRMFUZZ_MAX_UNIQUE_RECORDS];
static const unsigned char *firmfuzz_current_input = NULL;
static size_t firmfuzz_current_input_size = 0;

void firmfuzz_set_current_input(const unsigned char *data, size_t size) {{
    firmfuzz_current_input = data;
    firmfuzz_current_input_size = size;
}}

static unsigned long firmfuzz_current_input_digest(void) {{
    unsigned long h = 1469598103934665603UL;
    for (size_t i = 0; i < firmfuzz_current_input_size; ++i) {{
        h ^= (unsigned char)firmfuzz_current_input[i];
        h *= 1099511628211UL;
    }}
    return h;
}}

static const char *firmfuzz_contract_id(void) {{
    const char *env = getenv("FIRMFUZZ_CONTRACT_ID");
    return env && *env ? env : "{escaped_contract}";
}}

static unsigned long firmfuzz_env_ulong(const char *name, unsigned long fallback) {{
    const char *value = getenv(name);
    if (!value || !*value) return fallback;
    char *end = NULL;
    unsigned long parsed = strtoul(value, &end, 10);
    return end && *end == '\\0' && parsed > 0 ? parsed : fallback;
}}

static int firmfuzz_env_enabled(const char *name, int fallback) {{
    const char *value = getenv(name);
    if (!value || !*value) return fallback;
    if (strcmp(value, "0") == 0 || strcmp(value, "false") == 0 || strcmp(value, "off") == 0) return 0;
    return 1;
}}

static int firmfuzz_is_printable(unsigned char c) {{
    return c >= 0x20 && c <= 0x7e;
}}

static int firmfuzz_contains_marker(const char *s) {{
    if (!s) return 0;
    return strpbrk(s, ";|&`$<>\\n") != NULL;
}}

static int firmfuzz_contains_any(const char *s, const char **needles) {{
    if (!s) return 0;
    for (unsigned long i = 0; needles[i]; ++i) {{
        if (strstr(s, needles[i])) return 1;
    }}
    return 0;
}}

static int firmfuzz_short_fragment_is_security_evidence(const char *fragment, size_t len) {{
    if (!fragment || len < 2) return 0;
    if (strpbrk(fragment, ";|&`$<>\\n")) return 1;
    if (fragment[0] == '%' && len >= 2) return 1;
    for (size_t i = 0; i + 1 < len; ++i) {{
        if (fragment[i] == '.' && fragment[i + 1] == '.') return 1;
    }}
    return 0;
}}

static int firmfuzz_sample_contains_input_fragment(const char *sample) {{
    if (!sample || !firmfuzz_current_input || firmfuzz_current_input_size == 0) return 0;
    size_t sample_len = strnlen(sample, firmfuzz_env_ulong("FIRMFUZZ_SINK_MAX_SAMPLE_BYTES", FIRMFUZZ_DEFAULT_MAX_SAMPLE_BYTES));
    if (sample_len < 2) return 0;
    char fragment[65];
    for (size_t i = 0; i < firmfuzz_current_input_size; ++i) {{
        if (!firmfuzz_is_printable(firmfuzz_current_input[i])) continue;
        size_t run = 0;
        while (i + run < firmfuzz_current_input_size && run < sizeof(fragment) - 1 && firmfuzz_is_printable(firmfuzz_current_input[i + run])) {{
            fragment[run] = (char)firmfuzz_current_input[i + run];
            run++;
        }}
        fragment[run] = '\\0';
        for (size_t len = run; len >= 2; --len) {{
            char saved = fragment[len];
            fragment[len] = '\\0';
            if ((len >= 4 || firmfuzz_short_fragment_is_security_evidence(fragment, len)) && strstr(sample, fragment)) return 1;
            fragment[len] = saved;
            if (len == 2) break;
        }}
    }}
    return 0;
}}

static int firmfuzz_dangerous_path(const char *sample) {{
    const char *needles[] = {{"..", "/etc/", "/proc/", "/var/", "/tmp/", "/root/", NULL}};
    return firmfuzz_contains_any(sample, needles);
}}

static int firmfuzz_dangerous_network(const char *sample) {{
    const char *needles[] = {{"127.", "localhost", "10.", "192.168.", "172.16.", "169.254.169.254", "file://", NULL}};
    return firmfuzz_contains_any(sample, needles);
}}

static int firmfuzz_dangerous_format(const char *sample) {{
    const char *needles[] = {{"%n", "%s", "%p", "%x", "%lx", "%llx", NULL}};
    return firmfuzz_contains_any(sample, needles);
}}

static int firmfuzz_sensitive_config(const char *sample) {{
    const char *needles[] = {{"password", "passwd", "admin", "remote", "wan", "auth", "token", "secret", NULL}};
    return firmfuzz_contains_any(sample, needles);
}}

static unsigned long firmfuzz_hash_update(unsigned long h, const char *s, unsigned long limit) {{
    if (!s) return h;
    for (unsigned long i = 0; s[i] && i < limit; ++i) {{
        h ^= (unsigned char)s[i];
        h *= 1099511628211UL;
    }}
    return h;
}}

static int firmfuzz_seen_or_add(unsigned long h) {{
    for (unsigned long i = 0; i < firmfuzz_seen_count; ++i) {{
        if (firmfuzz_seen_hashes[i] == h) return 1;
    }}
    if (firmfuzz_seen_count < FIRMFUZZ_MAX_UNIQUE_RECORDS) {{
        firmfuzz_seen_hashes[firmfuzz_seen_count++] = h;
    }}
    return 0;
}}

static void firmfuzz_json_escape(FILE *fp, const char *s) {{
    if (!s) return;
    unsigned long max_bytes = firmfuzz_env_ulong("FIRMFUZZ_SINK_MAX_SAMPLE_BYTES", FIRMFUZZ_DEFAULT_MAX_SAMPLE_BYTES);
    for (unsigned long i = 0; s[i] && i < max_bytes; ++i) {{
        unsigned char c = (unsigned char)s[i];
        if (c == '\\\\' || c == '"') fprintf(fp, "\\\\%c", c);
        else if (c == '\\n') fputs("\\\\n", fp);
        else if (c == '\\r') fputs("\\\\r", fp);
        else if (c == '\\t') fputs("\\\\t", fp);
        else if (c < 0x20) fprintf(fp, "\\\\u%04x", c);
        else fputc(c, fp);
    }}
}}

static void firmfuzz_emit(const char *vuln_class, const char *sink, const char *field, const char *sample, int confirmed, const char *reason) {{
    const char *path = getenv("FIRMFUZZ_SINK_REPORT");
    if (!path || !*path) return;
    unsigned long max_records = firmfuzz_env_ulong("FIRMFUZZ_SINK_MAX_RECORDS", FIRMFUZZ_DEFAULT_MAX_RECORDS);
    unsigned long max_sample = firmfuzz_env_ulong("FIRMFUZZ_SINK_MAX_SAMPLE_BYTES", FIRMFUZZ_DEFAULT_MAX_SAMPLE_BYTES);
    if (firmfuzz_record_count >= max_records) return;
    int contains_fuzz = firmfuzz_sample_contains_input_fragment(sample);
    int has_marker = firmfuzz_contains_marker(sample);
    unsigned long h = 1469598103934665603UL;
    h = firmfuzz_hash_update(h, vuln_class, 128);
    h = firmfuzz_hash_update(h, sink, 128);
    h = firmfuzz_hash_update(h, field, 128);
    h = firmfuzz_hash_update(h, sample, max_sample);
    if (firmfuzz_seen_or_add(h)) return;
    FILE *fp = fopen(path, "a");
    if (!fp) return;
    fprintf(fp, "{{\\"contract_id\\":\\"");
    firmfuzz_json_escape(fp, firmfuzz_contract_id());
    fprintf(fp, "\\",\\"vulnerability_class\\":\\"");
    firmfuzz_json_escape(fp, vuln_class);
    fprintf(fp, "\\",\\"sink\\":\\"");
    firmfuzz_json_escape(fp, sink);
    fprintf(fp, "\\",\\"original_sink\\":\\"");
    firmfuzz_json_escape(fp, sink);
    fprintf(fp, "\\",\\"%s\\":\\"", field);
    firmfuzz_json_escape(fp, sample ? sample : "");
    fprintf(fp, "\\",\\"sink_invoked\\":true,\\"contains_fuzz_bytes\\":%s,\\"input_influence_status\\":\\"%s\\",\\"side_effect_blocked\\":true",
        contains_fuzz ? "true" : "false",
        contains_fuzz ? "runtime_observed" : "not_observed");
    if (sample && strlen(sample) > max_sample) fprintf(fp, ",\\"truncated\\":true");
    if (sample && has_marker) fprintf(fp, ",\\"shell_metacharacter_preservation\\":true");
    if (confirmed) {{
        fprintf(fp, ",\\"vulnerability_confirmed\\":true,\\"vulnerability_signal\\":true,\\"signal_reason\\":\\"");
        firmfuzz_json_escape(fp, reason ? reason : "confirmed_non_memory_vulnerability");
        fprintf(fp, "\\"");
    }}
    fprintf(fp, ",\\"input_digest\\":\\"%lx\\",\\"observation_source\\":\\"runtime_hook\\"", firmfuzz_current_input_digest());
    fprintf(fp, ",\\"observation_hash\\":\\"%lx\\"", h);
    fprintf(fp, "}}\\n");
    fclose(fp);
    firmfuzz_record_count++;
}}

static void firmfuzz_signal_if_confirmed(int confirmed, const char *vuln_class, const char *sink, const char *reason, const char *sample) {{
    if (!confirmed) return;
    fprintf(stderr, "FIRMFUZZ_VULN_SIGNAL class=%s sink=%s reason=%s\\n", vuln_class ? vuln_class : "", sink ? sink : "", reason ? reason : "");
    fflush(stderr);
    if (firmfuzz_env_enabled("FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK", 1)) abort();
    (void)sample;
}}

static int firmfuzz_command_confirmed(const char *sample) {{
    return firmfuzz_sample_contains_input_fragment(sample) && firmfuzz_contains_marker(sample);
}}

static int firmfuzz_path_confirmed(const char *sample) {{
    return firmfuzz_sample_contains_input_fragment(sample) && firmfuzz_dangerous_path(sample);
}}

static int firmfuzz_network_confirmed(const char *sample) {{
    return firmfuzz_sample_contains_input_fragment(sample) && firmfuzz_dangerous_network(sample);
}}

static int firmfuzz_format_confirmed(const char *sample) {{
    return firmfuzz_sample_contains_input_fragment(sample) && firmfuzz_dangerous_format(sample);
}}

static int firmfuzz_config_confirmed(const char *sample) {{
    return firmfuzz_sample_contains_input_fragment(sample) && firmfuzz_sensitive_config(sample);
}}

static int firmfuzz_config_kv_confirmed(const char *key, const char *value) {{
    int sensitive = firmfuzz_sensitive_config(key) || firmfuzz_sensitive_config(value);
    int influenced = firmfuzz_sample_contains_input_fragment(key) || firmfuzz_sample_contains_input_fragment(value);
    return sensitive && influenced;
}}

static int firmfuzz_memory_overflow_confirmed(const char *sample, size_t copy_len) {{
    /* Confirm when copy length exceeds heuristic overflow threshold (>256 bytes)
     * AND the fuzz input fragment is present in the source or length parameter. */
    if (copy_len <= 256) return 0;
    if (!sample || !sample[0]) {{
        /* No source string to match against — length-only heuristic:
         * confirm if input contains a length field that produced this copy_len. */
        if (firmfuzz_current_input && firmfuzz_current_input_size >= 4) {{
            for (size_t i = 0; i + 4 <= firmfuzz_current_input_size; ++i) {{
                uint32_t val = 0;
                memcpy(&val, firmfuzz_current_input + i, 4);
                if ((size_t)val == copy_len || (size_t)((val>>24)|((val>>16)&0xff00)|((val>>8)&0xff0000)|(val<<24)) == copy_len) return 1;
            }}
        }}
        return 0;
    }}
    return firmfuzz_sample_contains_input_fragment(sample);
}}

static int firmfuzz_format_overflow_confirmed(const char *format, size_t output_len) {{
    /* Confirm format-string overflow: dangerous format specifiers OR
     * excessive output length with fuzz-controlled format argument. */
    if (firmfuzz_dangerous_format(format)) return firmfuzz_sample_contains_input_fragment(format);
    if (output_len > 256) return firmfuzz_sample_contains_input_fragment(format);
    return 0;
}}

int sink_hook_system(const char *command) {{ int c = firmfuzz_command_confirmed(command); firmfuzz_emit("command_injection", "system", "argument_sample", command, c, "fuzz_controlled_command_metacharacter"); firmfuzz_signal_if_confirmed(c, "command_injection", "system", "fuzz_controlled_command_metacharacter", command); return 0; }}
FILE *sink_hook_popen(const char *command, const char *type) {{ (void)type; int c = firmfuzz_command_confirmed(command); firmfuzz_emit("command_injection", "popen", "argument_sample", command, c, "fuzz_controlled_command_metacharacter"); firmfuzz_signal_if_confirmed(c, "command_injection", "popen", "fuzz_controlled_command_metacharacter", command); errno = EPERM; return NULL; }}
int sink_hook_execve(const char *path, char *const argv[], char *const envp[]) {{ (void)argv; (void)envp; int c = firmfuzz_sample_contains_input_fragment(path); firmfuzz_emit("command_injection", "execve", "argument_sample", path, c, "fuzz_controlled_exec_path"); firmfuzz_signal_if_confirmed(c, "command_injection", "execve", "fuzz_controlled_exec_path", path); return 0; }}
int sink_hook_execvp(const char *file, char *const argv[]) {{ (void)argv; int c = firmfuzz_sample_contains_input_fragment(file); firmfuzz_emit("command_injection", "execvp", "argument_sample", file, c, "fuzz_controlled_exec_path"); firmfuzz_signal_if_confirmed(c, "command_injection", "execvp", "fuzz_controlled_exec_path", file); return 0; }}
int sink_hook_execl(const char *path, const char *arg, ...) {{ (void)arg; int c = firmfuzz_sample_contains_input_fragment(path); firmfuzz_emit("command_injection", "execl", "argument_sample", path, c, "fuzz_controlled_exec_path"); firmfuzz_signal_if_confirmed(c, "command_injection", "execl", "fuzz_controlled_exec_path", path); return 0; }}
int sink_hook_execlp(const char *file, const char *arg, ...) {{ (void)arg; int c = firmfuzz_sample_contains_input_fragment(file); firmfuzz_emit("command_injection", "execlp", "argument_sample", file, c, "fuzz_controlled_exec_path"); firmfuzz_signal_if_confirmed(c, "command_injection", "execlp", "fuzz_controlled_exec_path", file); return 0; }}
int sink_hook_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[]) {{ (void)actions; (void)attrp; (void)argv; (void)envp; if (pid) *pid = 0; int c = firmfuzz_sample_contains_input_fragment(path); firmfuzz_emit("command_injection", "posix_spawn", "argument_sample", path, c, "fuzz_controlled_exec_path"); firmfuzz_signal_if_confirmed(c, "command_injection", "posix_spawn", "fuzz_controlled_exec_path", path); return 0; }}
int sink_hook_open(const char *pathname, int flags, ...) {{ (void)flags; int c = firmfuzz_path_confirmed(pathname); firmfuzz_emit("path_traversal", "open", "path_sample", pathname, c, "fuzz_controlled_dangerous_path"); firmfuzz_signal_if_confirmed(c, "path_traversal", "open", "fuzz_controlled_dangerous_path", pathname); errno = EPERM; return -1; }}
FILE *sink_hook_fopen(const char *pathname, const char *mode) {{ (void)mode; int c = firmfuzz_path_confirmed(pathname); firmfuzz_emit("path_traversal", "fopen", "path_sample", pathname, c, "fuzz_controlled_dangerous_path"); firmfuzz_signal_if_confirmed(c, "path_traversal", "fopen", "fuzz_controlled_dangerous_path", pathname); errno = EPERM; return NULL; }}
int sink_hook_unlink(const char *pathname) {{ int c = firmfuzz_path_confirmed(pathname); firmfuzz_emit("path_traversal", "unlink", "path_sample", pathname, c, "fuzz_controlled_dangerous_path"); firmfuzz_signal_if_confirmed(c, "path_traversal", "unlink", "fuzz_controlled_dangerous_path", pathname); return 0; }}
int sink_hook_rename(const char *oldpath, const char *newpath) {{ const char *sample = oldpath ? oldpath : newpath; int c = firmfuzz_path_confirmed(sample); firmfuzz_emit("path_traversal", "rename", "path_sample", sample, c, "fuzz_controlled_dangerous_path"); firmfuzz_signal_if_confirmed(c, "path_traversal", "rename", "fuzz_controlled_dangerous_path", sample); return 0; }}
int sink_hook_stat(const char *pathname, struct stat *statbuf) {{ (void)statbuf; int c = firmfuzz_path_confirmed(pathname); firmfuzz_emit("path_traversal", "stat", "path_sample", pathname, c, "fuzz_controlled_dangerous_path"); firmfuzz_signal_if_confirmed(c, "path_traversal", "stat", "fuzz_controlled_dangerous_path", pathname); errno = ENOENT; return -1; }}
int sink_hook_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {{ (void)sockfd; (void)addr; (void)addrlen; firmfuzz_emit("ssrf_network_side_effect", "connect", "destination_sample", "sockaddr", 0, ""); errno = EPERM; return -1; }}
ssize_t sink_hook_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {{ (void)sockfd; (void)flags; (void)dest_addr; (void)addrlen; char sample_buf[257]; size_t n = len < sizeof(sample_buf) - 1 ? len : sizeof(sample_buf) - 1; if (buf && n > 0) memcpy(sample_buf, buf, n); sample_buf[n] = '\\0'; const char *sample = n > 0 ? sample_buf : "sockaddr"; int c = n > 0 && firmfuzz_network_confirmed(sample); firmfuzz_emit("ssrf_network_side_effect", "sendto", "destination_sample", sample, c, "fuzz_controlled_internal_destination"); firmfuzz_signal_if_confirmed(c, "ssrf_network_side_effect", "sendto", "fuzz_controlled_internal_destination", sample); return (ssize_t)len; }}
int sink_hook_printf(const char *format, ...) {{ int c = firmfuzz_format_confirmed(format); firmfuzz_emit("format_string", "printf", "format_sample", format, c, "fuzz_controlled_dangerous_format"); firmfuzz_signal_if_confirmed(c, "format_string", "printf", "fuzz_controlled_dangerous_format", format); return 0; }}
int sink_hook_fprintf(FILE *stream, const char *format, ...) {{ (void)stream; int c = firmfuzz_format_confirmed(format); firmfuzz_emit("format_string", "fprintf", "format_sample", format, c, "fuzz_controlled_dangerous_format"); firmfuzz_signal_if_confirmed(c, "format_string", "fprintf", "fuzz_controlled_dangerous_format", format); return 0; }}
void sink_hook_syslog(int priority, const char *format, ...) {{ (void)priority; int c = firmfuzz_format_confirmed(format); firmfuzz_emit("format_string", "syslog", "format_sample", format, c, "fuzz_controlled_dangerous_format"); firmfuzz_signal_if_confirmed(c, "format_string", "syslog", "fuzz_controlled_dangerous_format", format); }}
int sink_hook_nvram_set(const char *key, const char *value) {{ const char *sample = value ? value : key; int c = firmfuzz_config_kv_confirmed(key, value); firmfuzz_emit("config_tampering", "nvram_set", "argument_sample", sample, c, "fuzz_controlled_sensitive_config"); firmfuzz_signal_if_confirmed(c, "config_tampering", "nvram_set", "fuzz_controlled_sensitive_config", sample); return 0; }}
int sink_hook_uci_set(const char *key, const char *value) {{ const char *sample = value ? value : key; int c = firmfuzz_config_kv_confirmed(key, value); firmfuzz_emit("config_tampering", "uci_set", "argument_sample", sample, c, "fuzz_controlled_sensitive_config"); firmfuzz_signal_if_confirmed(c, "config_tampering", "uci_set", "fuzz_controlled_sensitive_config", sample); return 0; }}
int sink_hook_config_set(const char *key, const char *value) {{ const char *sample = value ? value : key; int c = firmfuzz_config_kv_confirmed(key, value); firmfuzz_emit("config_tampering", "config_set", "argument_sample", sample, c, "fuzz_controlled_sensitive_config"); firmfuzz_signal_if_confirmed(c, "config_tampering", "config_set", "fuzz_controlled_sensitive_config", sample); return 0; }}
int sink_hook_strcpy(char *dst, const char *src) {{ size_t len = src ? strlen(src) : 0; int c = firmfuzz_memory_overflow_confirmed(src, len); firmfuzz_emit("memory_corruption", "strcpy", "src_sample", src ? src : "", c, "unbounded_copy_with_input_control"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "strcpy", "unbounded_copy_with_input_control", src); if (src && dst) {{ size_t n = len < 4095 ? len : 4095; memcpy(dst, src, n); dst[n] = '\\0'; }} return 0; }}
int sink_hook_strcat(char *dst, const char *src) {{ (void)dst; size_t len = src ? strlen(src) : 0; int c = firmfuzz_memory_overflow_confirmed(src, len); firmfuzz_emit("memory_corruption", "strcat", "src_sample", src ? src : "", c, "unbounded_concat_with_input_control"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "strcat", "unbounded_concat_with_input_control", src); return 0; }}
int sink_hook_memcpy(void *dst, const void *src, size_t n) {{ int c = firmfuzz_memory_overflow_confirmed((const char *)src, n); firmfuzz_emit("memory_corruption", "memcpy", "length_sample", "", c, "input_controlled_length"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "memcpy", "input_controlled_length", ""); if (dst && src && n <= 4096) memcpy(dst, src, n); return 0; }}
int sink_hook_memmove(void *dst, const void *src, size_t n) {{ int c = firmfuzz_memory_overflow_confirmed((const char *)src, n); firmfuzz_emit("memory_corruption", "memmove", "length_sample", "", c, "input_controlled_length"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "memmove", "input_controlled_length", ""); if (dst && src && n <= 4096) memmove(dst, src, n); return 0; }}
char *sink_hook_gets(char *s) {{ (void)s; int c = 1; firmfuzz_emit("memory_corruption", "gets", "argument_sample", "", c, "unbounded_stdin_read"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "gets", "unbounded_stdin_read", ""); return NULL; }}
char *sink_hook_strncpy(char *dst, const char *src, size_t n) {{ int c = firmfuzz_memory_overflow_confirmed(src, n); firmfuzz_emit("memory_corruption", "strncpy", "length_sample", "", c, "input_controlled_length"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "strncpy", "input_controlled_length", ""); if (src && dst && n > 0) {{ size_t srclen = strlen(src); size_t copy = srclen < n ? srclen : n - 1; memcpy(dst, src, copy); dst[copy] = '\\0'; }} return dst; }}
char *sink_hook_strncat(char *dst, const char *src, size_t n) {{ int c = firmfuzz_memory_overflow_confirmed(src, n); firmfuzz_emit("memory_corruption", "strncat", "length_sample", "", c, "input_controlled_length"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "strncat", "input_controlled_length", ""); return dst; }}
int sink_hook_sprintf(char *str, const char *format, ...) {{ (void)str; int c = firmfuzz_format_overflow_confirmed(format, 0); firmfuzz_emit("memory_corruption", "sprintf", "format_sample", format ? format : "", c, "fuzz_controlled_format_with_buffer_write"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "sprintf", "fuzz_controlled_format_with_buffer_write", format); return 0; }}
int sink_hook_vsprintf(char *str, const char *format, va_list ap) {{ (void)str; (void)ap; int c = firmfuzz_format_overflow_confirmed(format, 0); firmfuzz_emit("memory_corruption", "vsprintf", "format_sample", format ? format : "", c, "fuzz_controlled_format_with_buffer_write"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "vsprintf", "fuzz_controlled_format_with_buffer_write", format); return 0; }}
int sink_hook_sscanf(const char *str, const char *format, ...) {{ (void)str; int c = firmfuzz_format_overflow_confirmed(format, 0); firmfuzz_emit("memory_corruption", "sscanf", "format_sample", format ? format : "", c, "fuzz_controlled_format_with_buffer_write"); firmfuzz_signal_if_confirmed(c, "memory_corruption", "sscanf", "fuzz_controlled_format_with_buffer_write", format); return 0; }}
'''


def enforce_sink_hooks_on_sources(
    output: Dict[str, Any],
    input_data: Dict[str, Any],
    phase_dir: Path,
) -> Dict[str, Any]:
    if not isinstance(output, dict) or output.get("status") not in {"success", None}:
        return output
    source_files = [Path(str(p)).expanduser() for p in input_data.get("source_files") or [] if str(p).strip()]
    if not source_files:
        output["hook_enforcement_status"] = "skipped_no_sources"
        return output
    state_model = resolve_firmware_state_model(input_data, input_data)
    selected_contract = input_data.get("selected_contract") if isinstance(input_data.get("selected_contract"), dict) else {}
    replacements = _required_hook_sinks(state_model, selected_contract)
    classes = _hook_classes_from_model_and_contract(state_model, selected_contract)
    vulnerability_model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    effective_sink = str(vulnerability_model.get("effective_sink") or "").strip()
    original_sink = str(vulnerability_model.get("original_sink") or _contract_name(selected_contract.get("sink")) or "").strip()
    if not replacements:
        output["hook_enforcement_status"] = "not_required"
        return output

    source_scan_paths = [path for path in source_files if path.exists() and path.is_file()]
    direct_before = _scan_direct_sink_calls_in_paths(source_scan_paths, replacements)
    required_names: List[str] = []
    if effective_sink in replacements:
        required_names.append(effective_sink)
    for item in direct_before:
        sink = str(item.get("sink") or "")
        if sink in replacements and sink not in required_names:
            required_names.append(sink)
    sink_name = _contract_name(selected_contract.get("sink")).strip()
    if not required_names and sink_name in replacements:
        required_names.append(sink_name)
    required_replacements = {name: replacements[name] for name in required_names}

    runtime_dir = phase_dir / "firmfuzz_hook_runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    header_path = runtime_dir / "firmfuzz_sink_hooks.h"
    source_path = runtime_dir / "firmfuzz_sink_hooks.c"
    contract_id = str(selected_contract.get("contract_id") or state_model.get("contract_id") or output.get("contract_id") or "")
    header_path.write_text(_hook_runtime_header(), encoding="utf-8")
    source_path.write_text(_hook_runtime_source(contract_id), encoding="utf-8")

    already_hooked = _scan_existing_hook_calls_in_paths(source_scan_paths, replacements)
    already_hooked_files = {str(item.get("file") or "") for item in already_hooked}
    rewritten: List[Dict[str, Any]] = []
    skipped: List[str] = []
    for path in source_files:
        if not path.exists() or not path.is_file():
            skipped.append(str(path))
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        new_text, rewrites = _rewrite_c_calls(text, replacements)
        if rewrites or str(path) in already_hooked_files:
            new_text = _insert_hook_header_include(new_text, header_path)
        if new_text != text:
            path.write_text(new_text, encoding="utf-8")
        if rewrites:
            for item in rewrites:
                item["file"] = str(path)
            rewritten.extend(rewrites)

    scan_paths = [path for path in source_files if path.exists() and path.is_file()]
    driver_raw = output.get("fuzzer_driver")
    driver = Path(str(driver_raw)).expanduser() if driver_raw else None
    if driver and driver.exists() and driver.is_file():
        scan_paths.append(driver)
    direct_remaining = _scan_direct_sink_calls_in_paths(scan_paths, replacements)
    validated_hooks = _scan_existing_hook_calls_in_paths(source_scan_paths, replacements)
    validated_sinks = {str(item.get("original_sink") or "") for item in validated_hooks}
    hard_required = _hard_hook_required(classes)
    missing_required = [name for name in required_replacements if name not in validated_sinks]

    driver_current_input_injected = False
    if driver and driver.exists() and driver.is_file():
        driver_text = driver.read_text(encoding="utf-8", errors="replace")
        driver_text = _insert_hook_header_include(driver_text, header_path)
        driver_text, driver_current_input_injected = _inject_current_input_into_driver(driver_text)
        driver.write_text(driver_text, encoding="utf-8")

    validated_count = len(validated_hooks)
    enforcement_success = validated_count > 0 and not direct_remaining and not missing_required
    if hard_required:
        enforcement_success = enforcement_success and driver_current_input_injected
    if not hard_required and not required_replacements:
        enforcement_success = not direct_remaining
    if enforcement_success:
        report_status = "success"
    elif hard_required and validated_count > 0 and not driver_current_input_injected:
        report_status = "failed_missing_current_input"
    elif validated_count <= 0:
        report_status = "failed_no_rewrites"
    else:
        report_status = "failed_unhooked_direct_sinks"
    report = {
        "status": report_status,
        "contract_id": contract_id,
        "requested_replacements": replacements,
        "supported_replacements": replacements,
        "required_replacements": required_replacements,
        "missing_required_rewrites": missing_required,
        "direct_sink_calls_remaining": direct_remaining,
        "effective_sink": effective_sink,
        "original_sink": original_sink,
        "rewritten_call_count": len(rewritten),
        "newly_rewritten_call_count": len(rewritten),
        "already_hooked_call_count": len(already_hooked),
        "validated_hooked_call_count": validated_count,
        "rewritten_sink_calls": rewritten,
        "already_hooked_sink_calls": already_hooked,
        "validated_hooked_sink_calls": validated_hooks,
        "skipped_sources": skipped,
        "hook_runtime_sources": [str(source_path)],
        "hook_runtime_headers": [str(header_path)],
    }
    report["driver_current_input_injected"] = driver_current_input_injected
    report_path = phase_dir / "hook_rewrite_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    output["hook_runtime_sources"] = [str(source_path)]
    output["hook_runtime_headers"] = [str(header_path)]
    output["hook_rewrite_report"] = str(report_path)
    output["hook_enforcement_status"] = "success" if enforcement_success else "failed"
    return output


def _c_string_literal(value: Any) -> str:
    """Return a conservative C string literal for generated harness support."""
    text = str(value or "")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r") + '"'


def _fixed_env_header() -> str:
    return r'''#ifndef FIRMFUZZ_FIXED_ENV_H
#define FIRMFUZZ_FIXED_ENV_H

#include <stddef.h>

char *firmfuzz_getenv(const char *name);
int firmfuzz_setenv(const char *name, const char *value, int overwrite);
int firmfuzz_unsetenv(const char *name);
int firmfuzz_putenv(char *assignment);
void firmfuzz_env_reset_case(void);

#endif
'''


def _fixed_env_source(environment_variables: List[Dict[str, Any]]) -> str:
    """Generate an allocation-free replacement for per-testcase environment mutation."""
    slots = []
    for item in environment_variables[:64]:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        slots.append((str(item["name"])[:127], str(item.get("default", ""))[:4095]))
    initializers = ",\n    ".join(
        "{" + _c_string_literal(name) + ", " + _c_string_literal(default) + ", " + _c_string_literal(default) + ", 1}"
        for name, default in slots
    ) or '{"", "", "", 0}'
    return f'''#include "firmfuzz_fixed_env.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define FIRMFUZZ_ENV_MAX_VALUE 4096

typedef struct {{
    char name[128];
    char initial[FIRMFUZZ_ENV_MAX_VALUE];
    char value[FIRMFUZZ_ENV_MAX_VALUE];
    int active;
}} firmfuzz_env_slot;

static firmfuzz_env_slot firmfuzz_env_slots[] = {{
    {initializers}
}};
static const size_t firmfuzz_env_slot_count = {len(slots)};

static firmfuzz_env_slot *firmfuzz_env_find(const char *name) {{
    size_t i;
    if (!name) return NULL;
    for (i = 0; i < firmfuzz_env_slot_count; ++i) {{
        if (strcmp(firmfuzz_env_slots[i].name, name) == 0) return &firmfuzz_env_slots[i];
    }}
    return NULL;
}}

void firmfuzz_env_reset_case(void) {{
    size_t i;
    for (i = 0; i < firmfuzz_env_slot_count; ++i) {{
        memcpy(firmfuzz_env_slots[i].value, firmfuzz_env_slots[i].initial, FIRMFUZZ_ENV_MAX_VALUE);
        firmfuzz_env_slots[i].active = 1;
    }}
}}

char *firmfuzz_getenv(const char *name) {{
    firmfuzz_env_slot *slot = firmfuzz_env_find(name);
    if (slot) return slot->active ? slot->value : NULL;
    return getenv(name);
}}

int firmfuzz_setenv(const char *name, const char *value, int overwrite) {{
    firmfuzz_env_slot *slot = firmfuzz_env_find(name);
    size_t len;
    if (!slot) {{ errno = ENOENT; return -1; }}
    if (!overwrite && slot->active) return 0;
    if (!value) value = "";
    len = strnlen(value, FIRMFUZZ_ENV_MAX_VALUE - 1);
    memcpy(slot->value, value, len);
    slot->value[len] = '\\0';
    slot->active = 1;
    return 0;
}}

int firmfuzz_unsetenv(const char *name) {{
    firmfuzz_env_slot *slot = firmfuzz_env_find(name);
    if (!slot) {{ errno = ENOENT; return -1; }}
    slot->value[0] = '\\0';
    slot->active = 0;
    return 0;
}}

int firmfuzz_putenv(char *assignment) {{
    char name[128];
    const char *equals;
    size_t name_len;
    if (!assignment || !(equals = strchr(assignment, '='))) {{ errno = EINVAL; return -1; }}
    name_len = (size_t)(equals - assignment);
    if (name_len == 0 || name_len >= sizeof(name)) {{ errno = EINVAL; return -1; }}
    memcpy(name, assignment, name_len);
    name[name_len] = '\\0';
    return firmfuzz_setenv(name, equals + 1, 1);
}}
'''


def _insert_env_header_include(text: str, header_path: Path) -> str:
    return _insert_runtime_header_include(text, header_path, "firmfuzz_fixed_env.h")




def _inject_env_reset_into_driver(text: str) -> Tuple[str, bool]:
    """Reset fixed slots at the start of the persistent libFuzzer callback."""
    if "firmfuzz_env_reset_case();" in text:
        return text, False
    pattern = re.compile(r"(int\s+LLVMFuzzerTestOneInput\s*\([^)]*\)\s*\{)")
    rewritten, count = pattern.subn(r"\1\n    firmfuzz_env_reset_case();", text, count=1)
    return rewritten, bool(count)


def _state_model_has_filesystem_state(state_model: Any) -> bool:
    return isinstance(state_model, dict) and any(
        bool(state_model.get(key)) for key in ("filesystem_fixtures", "path_remaps")
    )


def _filesystem_sandbox_helper_source() -> str:
    return r'''

#ifndef FIRMFUZZ_FS_SANDBOX_HELPER
#define FIRMFUZZ_FS_SANDBOX_HELPER
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *firmfuzz_fs_worker_id(void) {
    const char *worker = getenv("FIRMFUZZ_WORKER_ID");
    static char fallback_worker[32];
    if (worker && worker[0])
        return worker;
    snprintf(fallback_worker, sizeof(fallback_worker), "%ld", (long)getpid());
    return fallback_worker;
}

static const char *firmfuzz_fs_rw_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RW_BASE");
    return (base && base[0]) ? base : "fs_workers";
}

static const char *firmfuzz_fs_ro_base(void) {
    const char *base = getenv("FIRMFUZZ_FS_RO_BASE");
    return (base && base[0]) ? base : "fs_ro";
}

static int fs_mode_is_write(const char *mode) {
    return mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'));
}

static const char *firmfuzz_fs_map_path(const char *firmware_path,
                                        const char *mode,
                                        char *mapped,
                                        size_t mapped_size) {
    const char *write_base = firmfuzz_fs_rw_base();
    const char *read_base = firmfuzz_fs_ro_base();
    const char *base = fs_mode_is_write(mode) ? write_base : read_base;
    const char *path = firmware_path ? firmware_path : "";
    snprintf(mapped, mapped_size, "%s%s%s",
             base,
             (path[0] == '/') ? "" : "/",
             path);
    return mapped;
}

static void firmfuzz_fs_init_sandbox(void) {
    char mapped[4096];
    (void)firmfuzz_fs_worker_id();
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "r", mapped, sizeof(mapped));
    (void)firmfuzz_fs_map_path("/__firmfuzz_probe__", "w", mapped, sizeof(mapped));
}
#endif
'''


def _inject_filesystem_sandbox_into_driver(text: str) -> Tuple[str, bool, bool]:
    """Expose worker RW/shared RO filesystem sandbox contract in generated driver."""
    had_helper = "FIRMFUZZ_FS_SANDBOX_HELPER" in text or "firmfuzz_fs_init_sandbox(" in text
    helper_inserted = False
    if not had_helper:
        pattern = re.compile(r"(int\s+LLVMFuzzerTestOneInput\s*\([^)]*\)\s*\{)")
        match = pattern.search(text)
        insert_at = match.start() if match else len(text)
        text = text[:insert_at] + _filesystem_sandbox_helper_source() + "\n" + text[insert_at:]
        helper_inserted = True

    call_injected = False
    if "firmfuzz_fs_init_sandbox();" not in text:
        pattern = re.compile(r"(int\s+LLVMFuzzerTestOneInput\s*\([^)]*\)\s*\{)")
        text, count = pattern.subn(r"\1\n    firmfuzz_fs_init_sandbox();", text, count=1)
        call_injected = bool(count)
    return text, helper_inserted, call_injected


def _count_c_calls(text: str, names: List[str]) -> int:
    masked = _mask_c_comments_and_strings(text)
    return sum(len(re.findall(rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*\(", masked)) for name in names)


def _extract_c_function_body(text: str, function_name: str) -> str:
    """Best-effort extraction for simple generated C functions."""
    masked = _mask_c_comments_and_strings(text)
    match = re.search(rf"(?<![A-Za-z0-9_]){re.escape(function_name)}\s*\([^)]*\)\s*\{{", masked)
    if not match:
        return ""
    body_start = match.end() - 1
    depth = 0
    for idx in range(body_start, len(masked)):
        if masked[idx] == "{":
            depth += 1
        elif masked[idx] == "}":
            depth -= 1
            if depth == 0:
                return text[body_start:idx + 1]
    return text[body_start:]


def _extract_env_parser_body(driver_text: str) -> str:
    """Find a bounded fuzz-env parser even when Agent5 uses a custom name.

    Older gates looked only for parse_env_block().  Generated harnesses often
    use names such as parse_fuzz_env(), but the ABI is still env_block_then_stdin
    when the function scans testcase bytes with memchr() and writes entries via
    firmfuzz_setenv().
    """
    body = _extract_c_function_body(driver_text, "parse_env_block")
    if body:
        return body
    masked = _mask_c_comments_and_strings(driver_text)
    for match in re.finditer(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*env[A-Za-z0-9_]*)\s*\([^)]*\)\s*\{", masked, re.I):
        name = match.group(1)
        candidate = _extract_c_function_body(driver_text, name)
        candidate_masked = _mask_c_comments_and_strings(candidate)
        if (
            re.search(r"(?<![A-Za-z0-9_])memchr\s*\(", candidate_masked)
            and re.search(r"(?<![A-Za-z0-9_])firmfuzz_setenv\s*\(", candidate_masked)
        ):
            return candidate
    return ""


def _driver_has_env_block_parser(driver_text: str) -> bool:
    body = _extract_env_parser_body(driver_text)
    if body:
        return True
    masked = _mask_c_comments_and_strings(driver_text)
    return bool(
        re.search(r"(?<![A-Za-z0-9_])parse_env_block\s*\(", masked)
        or (
            re.search(r"(?<![A-Za-z0-9_])firmfuzz_setenv\s*\(", masked)
            and re.search(r"(?<![A-Za-z0-9_])memchr\s*\(", masked)
            and re.search(r"(?<![A-Za-z0-9_])push_stdin\s*\(", masked)
        )
    )


def _env_block_parser_compatibility(driver_text: str) -> Dict[str, Any]:
    parser_body = _extract_env_parser_body(driver_text)
    if not parser_body:
        return {"compatible": True, "reason": "no_parse_env_block"}
    lowered = parser_body.lower()
    masked = _mask_c_comments_and_strings(parser_body)
    first_null_text = "first null" in lowered and ("terminates env" in lowered or "boundary" in lowered)
    first_null_shape = bool(
        re.search(r"\benv_end\s*=\s*[A-Za-z_][A-Za-z0-9_]*\s*\?", masked)
        and re.search(r"\breturn\s+[A-Za-z_][A-Za-z0-9_]*\s*\?", masked)
    )
    first_nul_direct_return = bool(
        re.search(r"\b(?:term|nul)\s*=\s*(?:\([^)]*\)\s*)?memchr\s*\(", masked)
        and re.search(r"\breturn\s+(?:term|nul)\s*\?", masked)
    )
    has_empty_entry_terminator = bool(
        re.search(r"\b(?:nul|term)\s*==\s*(?:offset|data\s*\+\s*offset)", masked)
        or re.search(r"\bentry_len\s*==\s*0", masked)
        or re.search(r"\b(?:nul|term)\s*==\s*(?:data|Data)\s*\+\s*offset", masked)
    )
    empty_entry_skips_stdin_byte = bool(
        (
            re.search(r"\bentry_len\s*==\s*0", masked)
            or re.search(r"\b(?:nul|term)\s*==\s*(?:data|Data)\s*\+\s*offset", masked)
        )
        and (
            re.search(r"\boffset\s*\+=\s*2\s*;", masked)
            or re.search(r"\breturn\s+offset\s*\+\s*2\s*;", masked)
            or re.search(r"\breturn\s*\(\s*offset\s*\+\s*2\s*\)\s*;", masked)
        )
    )
    if first_null_text or ((first_null_shape or first_nul_direct_return) and not has_empty_entry_terminator):
        return {
            "compatible": False,
            "reason": "first_nul_terminates_env_block",
        }
    if empty_entry_skips_stdin_byte:
        return {
            "compatible": False,
            "reason": "double_nul_terminator_skips_first_stdin_byte",
        }
    return {"compatible": True, "reason": ""}


def _env_harness_static_findings(driver_text: str) -> Dict[str, Any]:
    """Detect generated harness env patterns that bypass or endanger the fixed shim."""
    masked = _mask_c_comments_and_strings(driver_text)
    private_markers: List[str] = []
    for marker in ("firmfuzz_envp", "firmfuzz_env_buf", "ENV_TABLE_MAX"):
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(marker)}(?![A-Za-z0-9_])", masked):
            private_markers.append(marker)
    if re.search(r"static\s+(?:void|int|char\s*\*|const\s+char\s*\*)\s+firmfuzz_env_set\s*\(", masked):
        private_markers.append("static_firmfuzz_env_set")
    elif re.search(r"(?<![A-Za-z0-9_])firmfuzz_env_set\s*\(", masked):
        private_markers.append("firmfuzz_env_set")

    parser_body = _extract_env_parser_body(driver_text)
    parser_masked = _mask_c_comments_and_strings(parser_body)
    unbounded_calls = sorted({
        name
        for name in ("strlen", "strchr", "strstr")
        if re.search(rf"(?<![A-Za-z0-9_]){name}\s*\(", parser_masked)
    })
    runner_control_keys = ("FIRMFUZZ_SINK_REPORT", "FIRMFUZZ_SINK_MAX_RECORDS", "FIRMFUZZ_SINK_MAX_SAMPLE_BYTES")
    runner_control_env_accesses = sorted({
        f"{func}({key})"
        for func in ("firmfuzz_getenv", "firmfuzz_setenv", "firmfuzz_unsetenv", "firmfuzz_putenv")
        for key in runner_control_keys
        if re.search(rf"(?<![A-Za-z0-9_]){func}\s*\([^)]*{key}", driver_text)
    })
    runner_control_mutations = [item for item in runner_control_env_accesses if not item.startswith("firmfuzz_getenv(")]

    violations: List[str] = []
    if private_markers:
        violations.append(
            "Driver defines a private environment table/helper instead of using the fixed-buffer shim API."
        )
    if unbounded_calls:
        violations.append(
            "Driver parses fuzz-controlled env bytes with unbounded C string APIs before proving a NUL boundary."
        )
    if runner_control_mutations:
        violations.append(
            "Driver mutates runner control environment keys through the fuzz-controlled fixed env shim."
        )
    parser_compatibility = _env_block_parser_compatibility(driver_text)
    if parser_compatibility.get("compatible") is False:
        if parser_compatibility.get("reason") == "double_nul_terminator_skips_first_stdin_byte":
            violations.append(
                "Driver env block parser consumes one byte past the double-NUL terminator, dropping the first stdin byte."
            )
        else:
            violations.append(
                "Driver env block parser treats the first NUL as the env/stdin boundary instead of requiring a double-NUL terminator."
            )
    return {
        "private_env_table_detected": bool(private_markers),
        "private_env_table_markers": private_markers,
        "bounded_parser_check": "failed" if unbounded_calls else "passed",
        "unbounded_env_parser_calls": unbounded_calls,
        "driver_uses_fixed_shim_api": bool(re.search(r"(?<![A-Za-z0-9_])firmfuzz_setenv\s*\(", masked)),
        "runner_env_keys_preserved": not runner_control_mutations,
        "runner_control_env_accesses": runner_control_env_accesses,
        "env_block_runtime_parser_compatible": bool(parser_compatibility.get("compatible")),
        "env_block_runtime_parser_reason": str(parser_compatibility.get("reason") or ""),
        "violations": violations,
    }


def _env_key_aliases(name: str) -> List[str]:
    """Return protocol/header aliases for a modeled environment key."""
    key = str(name or "").strip()
    aliases = [key] if key else []
    if key.startswith("HTTP_") and len(key) > 5:
        suffix = key[5:]
        aliases.extend([
            suffix,
            suffix.replace("_", "-"),
            suffix.replace("_", " "),
        ])
    for special in ("CONTENT_LENGTH", "CONTENT_TYPE", "QUERY_STRING", "REQUEST_METHOD"):
        if key == special:
            aliases.append(special.replace("_", "-"))
    deduped: List[str] = []
    seen = set()
    for item in aliases:
        norm = item.strip()
        if norm and norm.lower() not in seen:
            seen.add(norm.lower())
            deduped.append(norm)
    return deduped


def infer_harness_seed_abi(
    output: Dict[str, Any],
    input_data: Dict[str, Any],
    phase_dir: Path,
) -> Dict[str, Any]:
    """Describe how libFuzzer testcase bytes are decoded by the generated harness.

    The ABI is deliberately limited to directly fuzz-controlled byte framing.
    Firmware files, templates, path remaps, and mutable runtime state remain in
    firmware_state_model and are not represented as seed segments.
    """
    driver_path = Path(str(output.get("fuzzer_driver") or "")).expanduser()
    driver_text = ""
    if driver_path.exists() and driver_path.is_file():
        driver_text = driver_path.read_text(encoding="utf-8", errors="replace")
    masked = _mask_c_comments_and_strings(driver_text)
    state_model = resolve_firmware_state_model(input_data, input_data)
    env_names = [
        str(item.get("name"))
        for item in state_model.get("environment_variables", [])
        if isinstance(item, dict) and item.get("name")
    ]
    setenv_keys = re.findall(r'firmfuzz_setenv\s*\(\s*"([^"]+)"', driver_text)
    modeled_env_keys = list(dict.fromkeys(env_names + [str(k) for k in setenv_keys if str(k).strip()]))

    has_env_block = _driver_has_env_block_parser(driver_text)
    extracted_fields = re.findall(
        r"(?:const\s+)?(?:uint8_t|unsigned\s+char|char)\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*extract_field\s*\(",
        masked,
    )
    field_index_by_var = {name: idx for idx, name in enumerate(extracted_fields)}
    setenv_exprs = re.findall(
        r'firmfuzz_setenv\s*\(\s*"([^"]+)"\s*,\s*(.*?)\s*,\s*1\s*\)',
        driver_text,
        flags=re.S,
    )
    positional_env_fields: List[Dict[str, Any]] = []
    used_field_indexes = set()
    for key, expr in setenv_exprs:
        for var, idx in field_index_by_var.items():
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(var)}(?![A-Za-z0-9_])", expr):
                positional_env_fields.append({
                    "index": idx,
                    "variable": var,
                    "key": key,
                    "aliases": _env_key_aliases(key),
                })
                used_field_indexes.add(idx)
                break
    if not positional_env_fields:
        buffered_setenv_fields = re.findall(
            r"extract_field\s*\([^;]+?\)\s*==\s*0\s*\)\s*"
            r"firmfuzz_setenv\s*\(\s*\"([^\"]+)\"\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*1\s*\)",
            driver_text,
            flags=re.S,
        )
        for idx, (key, buf_var) in enumerate(buffered_setenv_fields):
            positional_env_fields.append({
                "index": idx,
                "variable": buf_var,
                "key": key,
                "aliases": _env_key_aliases(key),
            })
    positional_env_fields.sort(key=lambda item: int(item["index"]))
    has_positional_env_fields = bool(positional_env_fields)
    has_stdin = bool(re.search(r"(?<![A-Za-z0-9_])(?:push_stdin|firmfuzz_push_stdin|set_input)\s*\(", masked))
    has_socket = bool(re.search(r"(?<![A-Za-z0-9_])(?:usock_recv|firmfuzz_usock|recvfrom|recv)\s*\(", masked))
    has_argv = bool(re.search(r"\bargv\s*\[|\bargc\b|char\s*\*\s*argv\s*\[", masked))

    if has_positional_env_fields:
        layout_kind = "nul_fields_then_stdin"
        segments = [
            {
                "name": "env_fields",
                "kind": "nul_terminated_fields",
                "order": 0,
                "field_count": len(extracted_fields),
                "fields": positional_env_fields,
            },
            {"name": "stdin", "kind": "stdin", "order": 1},
        ]
    elif has_env_block:
        layout_kind = "env_block_then_stdin"
        segments = [
            {"name": "env_block", "kind": "env_block", "order": 0},
            {"name": "stdin", "kind": "stdin", "order": 1},
        ]
    elif has_argv:
        layout_kind = "argv_env_stdin"
        segments = [{"name": "argv", "kind": "argv", "order": 0}]
        if has_stdin:
            segments.append({"name": "stdin", "kind": "stdin", "order": 1})
    elif has_socket:
        layout_kind = "socket_stream"
        segments = [{"name": "socket_stream", "kind": "socket_stream", "order": 0}]
    elif has_stdin:
        layout_kind = "stdin_only"
        segments = [{"name": "stdin", "kind": "stdin", "order": 0}]
    else:
        layout_kind = "raw_bytes"
        segments = [{"name": "raw", "kind": "raw_bytes", "order": 0}]

    bindings: List[Dict[str, Any]] = []
    if layout_kind == "nul_fields_then_stdin":
        for field in positional_env_fields:
            key = str(field.get("key") or "")
            bindings.append({
                "source": key,
                "channel": "environment",
                "segment": "env_fields",
                "key": key,
                "field_index": int(field.get("index") or 0),
                "field_variable": field.get("variable", ""),
                "aliases": field.get("aliases") or _env_key_aliases(key),
            })
    elif layout_kind in {"env_block_then_stdin", "argv_env_stdin"}:
        for key in modeled_env_keys:
            bindings.append({
                "source": key,
                "channel": "environment",
                "segment": "env_block",
                "key": key,
                "aliases": _env_key_aliases(key),
            })
    if layout_kind in {"stdin_only", "env_block_then_stdin", "argv_env_stdin"}:
        bindings.append({
            "source": "stdin",
            "channel": "stdin",
            "segment": "stdin",
            "aliases": ["stdin", "body", "request_body", "payload"],
        })
    if layout_kind == "socket_stream":
        bindings.append({
            "source": "socket_stream",
            "channel": "socket",
            "segment": "socket_stream",
            "aliases": ["socket", "network", "packet", "payload"],
        })

    evidence = {
        "driver_path": str(driver_path) if driver_path else "",
        "has_parse_env_block": has_env_block,
        "env_block_runtime_parser_compatible": _env_block_parser_compatibility(driver_text).get("compatible", True),
        "env_block_runtime_parser_reason": _env_block_parser_compatibility(driver_text).get("reason", ""),
        "has_positional_env_fields": has_positional_env_fields,
        "extract_field_variables": extracted_fields,
        "positional_env_fields": positional_env_fields,
        "has_stdin_runtime": has_stdin,
        "has_socket_runtime": has_socket,
        "has_argv_construction": has_argv,
        "firmfuzz_setenv_keys": sorted(set(setenv_keys)),
        "modeled_env_keys": modeled_env_keys,
        "filesystem_fixtures_in_state_model": len(state_model.get("filesystem_fixtures") or []),
        "filesystem_fixtures_excluded_from_seed_abi": True,
    }
    abi = {
        "version": 1,
        "layout_kind": layout_kind,
        "segments": segments,
        "bindings": bindings,
        "parser_rules": {
            "env_entry_separator": "\\0",
            "env_block_terminator": "\\0\\0",
            "runtime_parser_compatible": bool(_env_block_parser_compatibility(driver_text).get("compatible", True)),
            "env_assignment": "KEY=VALUE",
            "stdin_after_env_block": layout_kind == "env_block_then_stdin",
            "unknown_env_key_policy": "ignored_by_fixed_shim_unless_modeled",
            "max_payload_bytes": 4096,
            "file_fixtures_policy": "firmware_state_model_only",
        },
        "evidence": evidence,
        "status": (
            "invalid_runtime_parser"
            if layout_kind == "env_block_then_stdin" and not _env_block_parser_compatibility(driver_text).get("compatible", True)
            else ("success" if layout_kind != "custom" else "custom_layout_unencoded")
        ),
    }
    report_path = phase_dir / "harness_seed_abi.json"
    report_path.write_text(json.dumps(abi, indent=2, ensure_ascii=False), encoding="utf-8")
    abi["report_path"] = str(report_path)
    return abi


def enforce_fixed_buffer_env_shim(
    output: Dict[str, Any], input_data: Dict[str, Any], phase_dir: Path
) -> Dict[str, Any]:
    """Make generated persistent harnesses avoid glibc setenv allocation growth."""
    if not isinstance(output, dict) or output.get("status") not in {"success", None}:
        return output
    driver_raw = output.get("fuzzer_driver")
    driver = Path(str(driver_raw)).expanduser() if driver_raw else None
    if not driver or not driver.exists() or not driver.is_file():
        return output
    state_model = resolve_firmware_state_model(input_data, input_data)
    environment_variables = [
        item for item in state_model.get("environment_variables", [])
        if isinstance(item, dict) and item.get("name")
    ]
    if not environment_variables:
        output["env_shim_status"] = "not_required"
        return output

    runtime_dir = phase_dir / "firmfuzz_env_runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    header_path = runtime_dir / "firmfuzz_fixed_env.h"
    source_path = runtime_dir / "firmfuzz_fixed_env.c"
    header_path.write_text(_fixed_env_header(), encoding="utf-8")
    source_path.write_text(_fixed_env_source(environment_variables), encoding="utf-8")

    driver_text = driver.read_text(encoding="utf-8", errors="replace")
    unsafe_before = _count_c_calls(driver_text, ["setenv", "unsetenv", "putenv"])
    driver_text, driver_rewrites = _rewrite_c_calls(driver_text, {
        "setenv": "firmfuzz_setenv",
        "unsetenv": "firmfuzz_unsetenv",
        "putenv": "firmfuzz_putenv",
        "getenv": "firmfuzz_getenv",
    })
    driver_text = _insert_env_header_include(driver_text, header_path)
    driver_text, reset_injected = _inject_env_reset_into_driver(driver_text)
    driver.write_text(driver_text, encoding="utf-8")
    static_findings = _env_harness_static_findings(driver_text)

    source_rewrites: List[Dict[str, Any]] = []
    skipped: List[str] = []
    source_unsafe_after = {name: 0 for name in ("setenv", "unsetenv", "putenv")}
    for raw_path in input_data.get("source_files") or []:
        path = Path(str(raw_path)).expanduser()
        if not path.exists() or not path.is_file():
            skipped.append(str(path))
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rewritten, rewrites = _rewrite_c_calls(text, {
            "getenv": "firmfuzz_getenv",
            "setenv": "firmfuzz_setenv",
            "unsetenv": "firmfuzz_unsetenv",
            "putenv": "firmfuzz_putenv",
        })
        uses_fixed_env_api = bool(
            re.search(
                r"\bfirmfuzz_(?:getenv|setenv|unsetenv|putenv|env_reset_case)\s*\(",
                rewritten,
            )
            or "firmfuzz_fixed_env.h" in rewritten
        )
        if rewrites or uses_fixed_env_api:
            rewritten = _insert_env_header_include(rewritten, header_path)
        if rewritten != text:
            path.write_text(rewritten, encoding="utf-8")
        if rewrites:
            for item in rewrites:
                item["file"] = str(path)
            source_rewrites.extend(rewrites)
        for name in source_unsafe_after:
            source_unsafe_after[name] += _count_c_calls(rewritten, [name])

    unsafe_after = {
        name: _count_c_calls(driver_text, [name]) + source_unsafe_after[name]
        for name in ("setenv", "unsetenv", "putenv")
    }
    violations = list(static_findings["violations"])
    if any(unsafe_after.values()):
        violations.append("Persistent fuzz driver still contains real environment mutation calls.")
    report = {
        "strategy": "fixed_buffer_getenv_shim",
        "modeled_env_count": len(environment_variables),
        "value_capacity": 4095,
        "ignored_unknown_env_policy": "return_ENOENT_without_dynamic_allocation",
        "value_truncation_policy": "truncate_to_4095_bytes",
        "driver_path": str(driver),
        "rewritten_getenv_count": sum(1 for item in driver_rewrites + source_rewrites if item["original_sink"] == "getenv"),
        "rewritten_environment_mutation_count": sum(1 for item in driver_rewrites if item["original_sink"] in {"setenv", "unsetenv", "putenv"}),
        "hot_loop_setenv_count": unsafe_after["setenv"],
        "hot_loop_unsetenv_count": unsafe_after["unsetenv"],
        "hot_loop_putenv_count": unsafe_after["putenv"],
        "unsafe_mutations_before_rewrite": unsafe_before,
        "reset_injected": reset_injected,
        "runtime_sources": [str(source_path)],
        "runtime_headers": [str(header_path)],
        "skipped_sources": skipped,
        "violations": violations,
        "private_env_table_detected": static_findings["private_env_table_detected"],
        "private_env_table_markers": static_findings["private_env_table_markers"],
        "bounded_parser_check": static_findings["bounded_parser_check"],
        "unbounded_env_parser_calls": static_findings["unbounded_env_parser_calls"],
        "driver_uses_fixed_shim_api": static_findings["driver_uses_fixed_shim_api"],
        "runner_env_keys_preserved": static_findings["runner_env_keys_preserved"],
        "runner_control_env_accesses": static_findings["runner_control_env_accesses"],
        "env_block_runtime_parser_compatible": static_findings["env_block_runtime_parser_compatible"],
        "env_block_runtime_parser_reason": static_findings["env_block_runtime_parser_reason"],
    }
    report_path = phase_dir / "env_shim_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    output["env_shim_report"] = str(report_path)
    output["env_shim_status"] = "success" if not report["violations"] else "failed"
    if report["violations"]:
        output["status"] = "failed"
        output["error"] = "Fixed-buffer environment shim enforcement failed: " + "; ".join(report["violations"])
    output["hook_runtime_sources"] = list(dict.fromkeys((output.get("hook_runtime_sources") or []) + [str(source_path)]))
    output["hook_runtime_headers"] = list(dict.fromkeys((output.get("hook_runtime_headers") or []) + [str(header_path)]))
    return output


def enforce_filesystem_sandbox_on_driver(
    output: Dict[str, Any], input_data: Dict[str, Any], phase_dir: Path
) -> Dict[str, Any]:
    """Make state-only filesystem fixtures visible to the harness runtime.

    File fixtures are not seed channels, but any modeled filesystem state still
    requires a worker RW/shared RO sandbox contract so Agent8 can provide
    per-testcase isolated roots.
    """
    if not isinstance(output, dict) or output.get("status") not in {"success", None}:
        return output
    phase_dir.mkdir(parents=True, exist_ok=True)
    state_model = resolve_firmware_state_model(input_data, input_data)
    if not _state_model_has_filesystem_state(state_model):
        output["filesystem_sandbox_status"] = "not_required"
        return output

    driver_raw = output.get("fuzzer_driver")
    driver = Path(str(driver_raw)).expanduser() if driver_raw else None
    if not driver or not driver.exists() or not driver.is_file():
        output["filesystem_sandbox_status"] = "failed"
        output["filesystem_sandbox_report"] = {
            "status": "failed",
            "violations": ["missing_fuzzer_driver"],
        }
        return output

    before = driver.read_text(encoding="utf-8", errors="replace")
    after, helper_inserted, call_injected = _inject_filesystem_sandbox_into_driver(before)
    if after != before:
        driver.write_text(after, encoding="utf-8")

    report = {
        "status": "success",
        "driver_path": str(driver),
        "filesystem_fixture_count": len(state_model.get("filesystem_fixtures") or []),
        "path_remap_count": len(state_model.get("path_remaps") or []),
        "fixture_policy": "state_only_unless_runtime_override_evidence",
        "helper_inserted": helper_inserted,
        "init_call_injected": call_injected,
        "has_worker_writable_root": "FIRMFUZZ_FS_RW_BASE" in after or "fs_workers" in after,
        "has_shared_readonly_root": "FIRMFUZZ_FS_RO_BASE" in after or "fs_ro" in after,
        "has_mode_sensitive_file_remap": "fs_mode_is_write" in after or "write_base" in after,
        "violations": [],
    }
    if not report["has_worker_writable_root"]:
        report["violations"].append("missing_worker_writable_root")
    if not report["has_shared_readonly_root"]:
        report["violations"].append("missing_shared_readonly_root")
    if not report["has_mode_sensitive_file_remap"]:
        report["violations"].append("missing_mode_sensitive_file_remap")

    report_path = phase_dir / "filesystem_sandbox_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    output["filesystem_sandbox_report"] = str(report_path)
    output["filesystem_sandbox_status"] = "success" if not report["violations"] else "failed"
    if report["violations"]:
        output["status"] = "failed"
        output["error"] = "Filesystem sandbox enforcement failed: " + "; ".join(report["violations"])
    return output


# ── Deterministic Agent Implementations ───────────────────────────────────

def _sink_spec(
    category: str,
    danger_level: str,
    vulnerability_classes: List[str],
    observation_policy: str,
    evidence_requirements: List[str],
    harness_guidance: List[str],
    seed_tags: List[str],
) -> Dict[str, Any]:
    return {
        "category": category,
        "danger_level": danger_level,
        "vulnerability_classes": vulnerability_classes,
        "observation_policy": observation_policy,
        "evidence_requirements": evidence_requirements,
        "harness_guidance": harness_guidance,
        "seed_tags": seed_tags,
    }


COMMAND_EVIDENCE = [
    "sink_invoked",
    "sink_argument_contains_fuzz_bytes",
    "sink_argument_preserves_shell_metacharacter",
    "real_firmware_replay_confirms_effect",
]
MEMORY_EVIDENCE = [
    "sanitizer_or_libfuzzer_crash",
    "crash_stack_in_firmware_logic",
    "input_controls_length_buffer_or_index",
    "harness_artifact_excluded",
    "runtime_hook_observation",
]
FORMAT_EVIDENCE = [
    "format_sink_invoked",
    "format_argument_contains_fuzz_bytes",
    "format_payload_preserved",
    "sanitizer_or_sink_hook_confirms_effect",
]
FILE_EVIDENCE = [
    "file_sink_invoked",
    "path_argument_contains_fuzz_bytes",
    "resolved_path_crosses_policy_boundary",
    "filesystem_observation_or_diff_recorded",
]
CONFIG_EVIDENCE = [
    "config_sink_invoked",
    "config_key_or_value_contains_fuzz_bytes",
    "firmware_state_diff_recorded",
    "real_firmware_replay_confirms_persistence",
]
AUTH_EVIDENCE = [
    "privileged_sink_reached_without_valid_auth_state",
    "auth_or_session_obligation_recorded",
    "input_controls_session_or_credential_state",
    "real_firmware_replay_confirms_privileged_effect",
]
NETWORK_EVIDENCE = [
    "network_sink_invoked",
    "destination_argument_contains_fuzz_bytes",
    "network_destination_recorded",
    "real_firmware_replay_confirms_network_effect",
]
RESOURCE_EVIDENCE = [
    "timeout_oom_or_service_restart_observed",
    "resource_growth_recorded",
    "crash_or_hang_stack_in_firmware_logic",
    "harness_artifact_excluded",
]
INFOLEAK_EVIDENCE = [
    "sensitive_source_read",
    "output_sink_invoked",
    "output_contains_sensitive_marker",
    "real_firmware_replay_confirms_output",
]


SINK_DB: Dict[str, Dict[str, Any]] = {
    "system": _sink_spec("execution", "critical", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "command_separators"]),
    "popen": _sink_spec("execution", "critical", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "command_separators"]),
    "execve": _sink_spec("execution", "high", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "argv_vectors"]),
    "execl": _sink_spec("execution", "high", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "argv_vectors"]),
    "execlp": _sink_spec("execution", "high", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "argv_vectors"]),
    "execvp": _sink_spec("execution", "high", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "argv_vectors"]),
    "posix_spawn": _sink_spec("execution", "high", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "argv_vectors"]),
    "doSystem": _sink_spec("execution", "critical", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "command_separators"]),
    "do_system": _sink_spec("execution", "critical", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "command_separators"]),
    "COMMAND": _sink_spec("execution", "critical", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "command_separators"]),
    "eval": _sink_spec("execution", "critical", ["command_injection"], "intercept_and_record_argument", COMMAND_EVIDENCE, ["hook_execution_sink", "do_not_execute_host_command", "record_argument", "emit_sink_hit_report"], ["shell_metacharacters", "command_separators"]),
    "strcpy": _sink_spec("memory", "critical", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "null_bytes"]),
    "strcat": _sink_spec("memory", "critical", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "null_bytes"]),
    "sprintf": _sink_spec("format_string", "critical", ["memory_corruption", "format_string"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "hook_printf_family", "record_format_argument", "enable_sanitizers"], ["format_strings", "long_strings"]),
    "vsprintf": _sink_spec("format_string", "critical", ["memory_corruption", "format_string"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "hook_printf_family", "record_format_argument", "enable_sanitizers"], ["format_strings", "long_strings"]),
    "snprintf": _sink_spec("format_string", "high", ["format_string", "memory_corruption"], "sanitizer_or_format_hook", FORMAT_EVIDENCE, ["hook_printf_family", "record_format_argument", "enable_sanitizers"], ["format_strings", "length_boundaries"]),
    "vsnprintf": _sink_spec("format_string", "high", ["format_string", "memory_corruption"], "sanitizer_or_format_hook", FORMAT_EVIDENCE, ["hook_printf_family", "record_format_argument", "enable_sanitizers"], ["format_strings", "length_boundaries"]),
    "gets": _sink_spec("memory", "critical", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "null_bytes"]),
    "strncpy": _sink_spec("memory", "high", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "length_boundaries"]),
    "strncat": _sink_spec("memory", "high", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "length_boundaries"]),
    "memcpy": _sink_spec("memory", "high", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "length_boundaries"]),
    "memmove": _sink_spec("memory", "high", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "length_boundaries"]),
    "memset": _sink_spec("memory", "high", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["long_strings", "length_boundaries"]),
    "strtok": _sink_spec("memory", "high", ["memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "preserve_crash_stack", "exclude_harness_artifacts"], ["delimiter_mutation", "null_bytes"]),
    "sscanf": _sink_spec("format_string", "high", ["format_string", "memory_corruption"], "memory_hook", MEMORY_EVIDENCE, ["hook_memory_copy", "hook_printf_family", "record_format_argument", "enable_sanitizers"], ["format_strings", "long_strings"]),
    "printf": _sink_spec("format_string", "high", ["format_string"], "format_argument_hook", FORMAT_EVIDENCE, ["hook_printf_family", "record_format_argument"], ["format_strings"]),
    "fprintf": _sink_spec("format_string", "high", ["format_string", "information_leak"], "format_argument_hook", FORMAT_EVIDENCE, ["hook_printf_family", "record_format_argument"], ["format_strings"]),
    "syslog": _sink_spec("format_string", "high", ["format_string", "information_leak"], "format_argument_hook", FORMAT_EVIDENCE, ["hook_printf_family", "record_format_argument", "record_output_sample"], ["format_strings"]),
    "vsyslog": _sink_spec("format_string", "high", ["format_string", "information_leak"], "format_argument_hook", FORMAT_EVIDENCE, ["hook_printf_family", "record_format_argument", "record_output_sample"], ["format_strings"]),
    "open": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_access"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "fopen": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_access"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "fopen64": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_access"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "unlink": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_write"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "remove": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_write"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "rename": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_write"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "stat": _sink_spec("file_access", "medium", ["path_traversal", "arbitrary_file_access"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "lstat": _sink_spec("file_access", "medium", ["path_traversal", "arbitrary_file_access"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "opendir": _sink_spec("file_access", "medium", ["path_traversal", "arbitrary_file_access"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "chmod": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_write"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "chown": _sink_spec("file_access", "high", ["path_traversal", "arbitrary_file_write"], "filesystem_path_hook", FILE_EVIDENCE, ["hook_file_api", "record_resolved_path", "use_worker_rw_shared_ro_sandbox"], ["path_traversal", "sensitive_paths"]),
    "nvram_set": _sink_spec("config_state", "high", ["config_tampering"], "config_state_hook", CONFIG_EVIDENCE, ["hook_config_api", "record_key_value", "record_state_diff"], ["config_keys", "admin_values"]),
    "nvram_commit": _sink_spec("config_state", "medium", ["config_tampering"], "config_state_hook", CONFIG_EVIDENCE, ["hook_config_api", "record_key_value", "record_state_diff"], ["config_keys", "admin_values"]),
    "uci_set": _sink_spec("config_state", "high", ["config_tampering"], "config_state_hook", CONFIG_EVIDENCE, ["hook_config_api", "record_key_value", "record_state_diff"], ["config_keys", "admin_values"]),
    "uci_commit": _sink_spec("config_state", "medium", ["config_tampering"], "config_state_hook", CONFIG_EVIDENCE, ["hook_config_api", "record_key_value", "record_state_diff"], ["config_keys", "admin_values"]),
    "config_set": _sink_spec("config_state", "high", ["config_tampering"], "config_state_hook", CONFIG_EVIDENCE, ["hook_config_api", "record_key_value", "record_state_diff"], ["config_keys", "admin_values"]),
    "acosNvramConfig_set": _sink_spec("config_state", "high", ["config_tampering"], "config_state_hook", CONFIG_EVIDENCE, ["hook_config_api", "record_key_value", "record_state_diff"], ["config_keys", "admin_values"]),
    "connect": _sink_spec("network", "high", ["ssrf_network_side_effect"], "network_destination_hook", NETWORK_EVIDENCE, ["hook_network_api", "record_destination", "block_real_external_network"], ["urls", "internal_ips"]),
    "sendto": _sink_spec("network", "medium", ["ssrf_network_side_effect", "information_leak"], "network_destination_hook", NETWORK_EVIDENCE, ["hook_network_api", "record_destination", "block_real_external_network"], ["urls", "internal_ips"]),
    "send": _sink_spec("network", "medium", ["ssrf_network_side_effect", "information_leak"], "network_destination_hook", NETWORK_EVIDENCE, ["hook_network_api", "record_destination", "record_output_sample"], ["urls", "internal_ips"]),
    "curl_easy_setopt": _sink_spec("network", "high", ["ssrf_network_side_effect"], "network_destination_hook", NETWORK_EVIDENCE, ["hook_network_api", "record_destination", "block_real_external_network"], ["urls", "internal_ips"]),
    "wget": _sink_spec("network", "high", ["ssrf_network_side_effect"], "network_destination_hook", NETWORK_EVIDENCE, ["hook_network_api", "record_destination", "block_real_external_network"], ["urls", "internal_ips"]),
    "http_request": _sink_spec("network", "high", ["ssrf_network_side_effect"], "network_destination_hook", NETWORK_EVIDENCE, ["hook_network_api", "record_destination", "block_real_external_network"], ["urls", "internal_ips"]),
    "check_auth": _sink_spec("auth_decision", "high", ["auth_bypass"], "auth_decision_observation", AUTH_EVIDENCE, ["model_auth_state", "record_privileged_reachability", "require_replay"], ["cookies", "session_tokens"]),
    "verify_session": _sink_spec("auth_decision", "high", ["auth_bypass"], "auth_decision_observation", AUTH_EVIDENCE, ["model_auth_state", "record_privileged_reachability", "require_replay"], ["cookies", "session_tokens"]),
    "is_admin": _sink_spec("auth_decision", "high", ["auth_bypass"], "auth_decision_observation", AUTH_EVIDENCE, ["model_auth_state", "record_privileged_reachability", "require_replay"], ["cookies", "session_tokens"]),
    "login_check": _sink_spec("auth_decision", "high", ["auth_bypass"], "auth_decision_observation", AUTH_EVIDENCE, ["model_auth_state", "record_privileged_reachability", "require_replay"], ["cookies", "session_tokens"]),
    "auth_check": _sink_spec("auth_decision", "high", ["auth_bypass"], "auth_decision_observation", AUTH_EVIDENCE, ["model_auth_state", "record_privileged_reachability", "require_replay"], ["cookies", "session_tokens"]),
    "write": _sink_spec("output", "medium", ["information_leak"], "output_sink_hook", INFOLEAK_EVIDENCE, ["hook_output_api", "record_output_sample", "mark_sensitive_sources"], ["secret_markers", "long_strings"]),
    "fwrite": _sink_spec("output", "medium", ["information_leak"], "output_sink_hook", INFOLEAK_EVIDENCE, ["hook_output_api", "record_output_sample", "mark_sensitive_sources"], ["secret_markers", "long_strings"]),
    "puts": _sink_spec("output", "low", ["information_leak"], "output_sink_hook", INFOLEAK_EVIDENCE, ["hook_output_api", "record_output_sample", "mark_sensitive_sources"], ["secret_markers", "long_strings"]),
    "malloc": _sink_spec("allocation", "medium", ["resource_exhaustion", "memory_corruption"], "resource_and_sanitizer_monitor", RESOURCE_EVIDENCE, ["enable_sanitizers", "record_rss_growth", "record_timeout"], ["large_sizes", "integer_boundaries"]),
    "realloc": _sink_spec("allocation", "medium", ["resource_exhaustion", "memory_corruption"], "resource_and_sanitizer_monitor", RESOURCE_EVIDENCE, ["enable_sanitizers", "record_rss_growth", "record_timeout"], ["large_sizes", "integer_boundaries"]),
    "calloc": _sink_spec("allocation", "medium", ["resource_exhaustion", "memory_corruption"], "resource_and_sanitizer_monitor", RESOURCE_EVIDENCE, ["enable_sanitizers", "record_rss_growth", "record_timeout"], ["large_sizes", "integer_boundaries"]),
    "free": _sink_spec("allocation", "medium", ["memory_corruption"], "sanitizer_crash", MEMORY_EVIDENCE, ["enable_sanitizers", "preserve_crash_stack", "exclude_harness_artifacts"], ["heap_patterns"]),
}

WRAPPER_CALLEE_CATEGORIES = {"execution", "file_access", "config_state", "network"}


def run_deterministic_agent(
    agent_id: str,
    config: Dict[str, Any],
    input_data: Dict[str, Any],
    phase_dir: Path,
    timeout_seconds: int,
    verbose: bool = False,
) -> Optional[Tuple[bool, Dict[str, Any], str]]:
    if agent_id == "agent2_sink_identifier":
        return run_agent2_sink_identifier(input_data)
    if agent_id == "agent3_call_graph_slicer":
        return run_agent3_slicer(input_data, phase_dir, timeout_seconds, verbose)
    if agent_id == "agent35_semantic_analyst" and str(input_data.get("semantic_analysis_mode") or "").lower() == "off":
        output = {
            "status": "skipped",
            "semantic_enrichments": [],
            "semantic_enrichment_summary": {"received": 0, "merged": 0, "ignored": 0, "reason": "semantic_analysis_mode=off"},
        }
        return True, output, json.dumps(output, indent=2)
    if agent_id == "agent45_state_modeler":
        return run_agent45_state_modeler(input_data, phase_dir)
    if agent_id == "agent7_seed_generator":
        return run_agent7_seed_generator(config, input_data, phase_dir, timeout_seconds, verbose)
    if agent_id == "agent8_fuzzer_runner":
        return run_agent8_fuzzer_runner(input_data, timeout_seconds)
    return None


def _lookup_sink_spec(name: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    if name in SINK_DB:
        return name, SINK_DB[name]
    lowered = name.lower()
    for known, spec in SINK_DB.items():
        if known.lower() == lowered:
            return known, spec
    return None


def _make_sink_record(
    name: str,
    address: str,
    spec: Dict[str, Any],
    evidence: Dict[str, Any],
    category_override: Optional[str] = None,
    wrapped_sink: str = "",
) -> Dict[str, Any]:
    category = category_override or str(spec.get("category") or "unknown")
    danger = str(spec.get("danger_level") or "low")
    record = {
        "name": name,
        "address": address,
        "addr": address,
        "category": category,
        "danger_level": danger,
        "vulnerability_classes": list(spec.get("vulnerability_classes") or []),
        "observation_policy": spec.get("observation_policy", ""),
        "evidence_requirements": list(spec.get("evidence_requirements") or []),
        "harness_guidance": list(spec.get("harness_guidance") or []),
        "seed_tags": list(spec.get("seed_tags") or []),
        "sink_evidence": [evidence],
        "is_low_priority": danger in {"medium", "low"},
        "priority_reason": f"{category} sink with {danger} danger level",
    }
    if wrapped_sink:
        record["wrapped_sink"] = wrapped_sink
        record["priority_reason"] = f"firmware wrapper around {wrapped_sink} with {danger} danger level"
    return record


def _extract_decompile_header(text: str, fallback_addr: str) -> Tuple[str, str]:
    name_match = re.search(r"func-name:\s*([^\s*]+)", text)
    addr_match = re.search(r"func-address:\s*([^\s*]+)", text)
    return (
        name_match.group(1).strip() if name_match else "",
        addr_match.group(1).strip() if addr_match else fallback_addr,
    )


def _find_wrapped_sink(text: str, wrapper_name: str) -> Optional[str]:
    for callee, spec in SINK_DB.items():
        if callee == wrapper_name:
            continue
        if spec.get("category") not in WRAPPER_CALLEE_CATEGORIES:
            continue
        if re.search(rf"\b{re.escape(callee)}\s*\(", text):
            return callee
    return None


def run_agent2_sink_identifier(input_data: Dict[str, Any]) -> Tuple[bool, Dict[str, Any], str]:
    export_dir = Path(str(input_data.get("ida_export_dir", ""))).expanduser()
    imports_path = export_dir / "imports.txt"
    if not imports_path.exists():
        return False, {"status": "error", "sink_functions": [], "error": f"Missing imports.txt: {imports_path}"}, ""

    danger_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    category_order = {
        "execution": 9,
        "firmware_wrapper_sink": 8,
        "config_state": 7,
        "network": 6,
        "memory": 6,
        "format_string": 5,
        "file_access": 5,
        "auth_decision": 3,
        "output": 2,
        "allocation": 1,
        "unknown": 0,
    }
    sinks = []
    seen = set()
    for line in imports_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" not in line or line.lstrip().startswith("#"):
            continue
        addr, name = [part.strip() for part in line.split(":", 1)]
        match = _lookup_sink_spec(name)
        if not match or name in seen:
            continue
        seen.add(name)
        canonical, spec = match
        sinks.append(
            _make_sink_record(
                name,
                addr,
                spec,
                {"source": "imports.txt", "match": canonical, "confidence": "high"},
            )
        )

    decompile_dir = export_dir / "decompile"
    if decompile_dir.exists():
        for source in sorted(decompile_dir.glob("*.c")):
            text = source.read_text(encoding="utf-8", errors="replace")
            func_name, func_addr = _extract_decompile_header(text, source.stem)
            if not func_name or func_name in seen:
                continue
            direct = _lookup_sink_spec(func_name)
            if direct:
                canonical, spec = direct
                seen.add(func_name)
                sinks.append(
                    _make_sink_record(
                        func_name,
                        func_addr,
                        spec,
                        {"source": "decompile_header", "match": canonical, "confidence": "medium", "file": str(source)},
                    )
                )
                continue
            wrapped = _find_wrapped_sink(text, func_name)
            if not wrapped:
                continue
            spec = copy.deepcopy(SINK_DB[wrapped])
            seen.add(func_name)
            sinks.append(
                _make_sink_record(
                    func_name,
                    func_addr,
                    spec,
                    {
                        "source": "decompile_callsite",
                        "match": func_name,
                        "wrapped_sink": wrapped,
                        "confidence": "medium",
                        "file": str(source),
                    },
                    category_override="firmware_wrapper_sink",
                    wrapped_sink=wrapped,
                )
            )

    sinks.sort(key=lambda s: (-danger_order.get(s["danger_level"], 0), -category_order.get(s["category"], 0), s["name"]))
    output = {
        "status": "success" if sinks else "failed",
        "sink_functions": sinks,
        "total_sink_functions_found": len(sinks),
        "ranked_processing_order": [s["name"] for s in sinks],
    }
    return bool(sinks), output, json.dumps(output, indent=2)


def run_agent3_slicer(
    input_data: Dict[str, Any],
    phase_dir: Path,
    timeout_seconds: int,
    verbose: bool = False,
) -> Tuple[bool, Dict[str, Any], str]:
    agent_dir = phase_dir / "agent3_call_graph_slicer"
    agent_dir.mkdir(parents=True, exist_ok=True)
    entry_path = agent_dir / "agent3_entry_points_input.json"
    sink_path = agent_dir / "agent3_sink_functions_input.json"
    entry_path.write_text(json.dumps({"entry_points": input_data.get("entry_points", [])}, indent=2), encoding="utf-8")
    sink_path.write_text(
        json.dumps(
            {
                "sink_functions": input_data.get("sink_functions", []),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    cmd = [
        sys.executable,
        str(PROJECT_ROOT / "run_agent3.py"),
        "--entry-points",
        str(entry_path),
        "--sink-functions",
        str(sink_path),
        "--ida-export-dir",
        str(input_data.get("ida_export_dir", "")),
        "--output-dir",
        str(phase_dir),
    ]
    max_slices = input_data.get("max_output_slices")
    if isinstance(max_slices, int) and max_slices > 0:
        cmd.extend(["--max-slices", str(max_slices)])
    max_paths_per_sink = int(input_data.get("agent3_max_paths_per_sink") or 8)
    max_path_depth = int(input_data.get("agent3_max_path_depth") or 32)
    cmd.extend(["--max-paths-per-sink", str(max(1, max_paths_per_sink))])
    cmd.extend(["--max-path-depth", str(max(1, max_path_depth))])
    if verbose:
        print(f"  [LOCAL] {' '.join(shlex.quote(c) for c in cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
    raw = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
    output_path = agent_dir / "agent3_call_graph_slicer_output.json"
    if result.returncode != 0 or not output_path.exists():
        return False, {"status": "error", "slices": [], "error": raw[-2000:]}, raw
    output = load_json(output_path)
    return output.get("status") == "success", output, raw


ENV_DEFAULTS = {
    "REQUEST_METHOD": "POST",
    "CONTENT_TYPE": "application/x-www-form-urlencoded",
    "CONTENT_LENGTH": "0",
    "QUERY_STRING": "",
    "HTTP_COOKIE": "",
    "HTTP_SOAPACTION": "",
    "REMOTE_ADDR": "127.0.0.1",
    "SERVER_NAME": "localhost",
    "HTTP_USER_AGENT": "FirmFuzz",
}

FIRMWARE_PATH_RE = re.compile(
    r'["\'](/(?:var|etc|tmp|www|htdocs|dev|proc|sys|mnt|usr|home|runtime|config)[^"\'\s;]*)["\']'
)
GETENV_RE = re.compile(r'getenv\s*\(\s*["\']([^"\']+)["\']\s*\)')


def _contract_name(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("name") or value.get("function") or "").strip()
    return str(value or "").strip()


def _read_text_files(paths: List[Any], limit_per_file: int = 120000) -> Tuple[str, List[str]]:
    texts: List[str] = []
    read_paths: List[str] = []
    for raw in paths or []:
        path = Path(str(raw)).expanduser()
        if not path.exists() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:limit_per_file]
        except OSError:
            continue
        texts.append(text)
        read_paths.append(str(path))
    return "\n".join(texts), read_paths


def _classify_fixture_role(path: str) -> str:
    lowered = path.lower()
    if "passwd" in lowered or "auth" in lowered or "session" in lowered or "token" in lowered:
        return "authentication_state"
    if "config" in lowered or "nvram" in lowered or "/etc/" in lowered:
        return "configuration_state"
    if "/tmp/" in lowered or "/var/run/" in lowered or "run/" in lowered:
        return "runtime_scratch_state"
    if "www" in lowered or "htdocs" in lowered:
        return "web_resource_state"
    return "firmware_file_state"


RUNTIME_FILE_OVERRIDE_TOKENS = (
    "runtime_file_override",
    "runtime file override",
    "testcase writes file",
    "testcase bytes write file",
    "testcase-controlled file",
    "fuzz bytes write file",
    "fuzz-controlled file",
)


def _fixture_has_runtime_override_evidence(path: str, contract: Dict[str, Any], source_text: str = "") -> bool:
    """Return true only when evidence explicitly says testcase bytes override this file.

    Filesystem fixtures normally describe firmware state.  They become direct
    fuzz sources only when upstream semantic evidence or generated runtime code
    explicitly models testcase bytes being written into that runtime file.
    """
    lowered_path = str(path or "").lower()

    def relevant_text(value: Any) -> str:
        if isinstance(value, str):
            return value.lower()
        try:
            return json.dumps(value, ensure_ascii=False).lower()
        except (TypeError, ValueError):
            return str(value).lower()

    evidence_items: List[Any] = []
    if isinstance(contract, dict):
        evidence_items.extend(contract.get("state_dependencies") or [])
        evidence_items.extend(contract.get("semantic_obligations") or [])
        evidence_items.append(contract.get("runtime_file_overrides") or [])
        evidence_items.append(contract.get("file_overrides") or [])

    for item in evidence_items:
        text = relevant_text(item)
        if not text:
            continue
        has_override = any(token in text for token in RUNTIME_FILE_OVERRIDE_TOKENS)
        path_matches = not lowered_path or lowered_path in text
        if has_override and path_matches:
            return True

    source_lower = str(source_text or "").lower()
    if lowered_path and lowered_path in source_lower:
        explicit_runtime_write = any(token in source_lower for token in RUNTIME_FILE_OVERRIDE_TOKENS)
        testcase_write = any(
            marker in source_lower
            for marker in (
                "firmfuzz_write_runtime_file",
                "firmfuzz_runtime_file_override",
                "write_runtime_file_override",
            )
        )
        if explicit_runtime_write or testcase_write:
            return True
    return False


def _fixture_fuzzable(path: str, role: str, contract: Optional[Dict[str, Any]] = None, source_text: str = "") -> bool:
    return _fixture_has_runtime_override_evidence(path, contract or {}, source_text)


def _fixture_state_class(path: str, role: str, fuzzable: bool) -> str:
    lowered = path.lower()
    if role == "runtime_scratch_state" or any(token in lowered for token in ("/var/run/", "/tmp/", ".lock", ".pid")):
        return "runtime_scratch"
    if fuzzable or role in {"authentication_state", "configuration_state"}:
        return "mutable_fixture"
    return "immutable_fixture"


def _fixture_sandbox_root(state_class: str) -> str:
    return "ro" if state_class == "immutable_fixture" else "rw"


def _build_filesystem_sandbox_policy(output_dir: Path, fixtures: List[Dict[str, Any]], remaps: List[Dict[str, Any]]) -> Dict[str, Any]:
    enabled = bool(fixtures or remaps)
    return {
        "enabled": enabled,
        "method": "worker_rw_with_shared_ro_fallback",
        "rw_base_env": "FIRMFUZZ_FS_RW_BASE",
        "ro_base_env": "FIRMFUZZ_FS_RO_BASE",
        "worker_id_env": "FIRMFUZZ_WORKER_ID",
        "default_rw_root": str(output_dir / "fs_workers"),
        "default_ro_root": str(output_dir / "fs_ro"),
        "write_resolution": "worker_rw",
        "read_resolution_order": ["worker_rw", "shared_ro"],
        "parallel_safe": enabled,
        "fixture_roots": {
            "immutable_fixture": "shared_ro",
            "mutable_fixture": "worker_rw",
            "runtime_scratch": "worker_rw",
        },
        "required_harness_features": [
            "mode_sensitive_path_remap",
            "worker_specific_writable_root",
            "shared_readonly_fixture_root",
            "per_testcase_mutable_reset",
        ] if enabled else [],
    }


VULNERABILITY_OBSERVATION_MAP = {
    "command_injection": [
        "execution_sink_argument",
        "fuzz_byte_argument_influence",
        "shell_metacharacter_preservation",
    ],
    "memory_corruption": [
        "sanitizer_crash",
        "firmware_stack_frame",
        "harness_artifact_exclusion",
        "runtime_hook_observation",
        "memory_copy_with_input_control",
    ],
    "format_string": [
        "format_argument",
        "format_payload_preservation",
        "sanitizer_or_hook_effect",
    ],
    "path_traversal": [
        "resolved_filesystem_path",
        "path_policy_boundary_crossing",
        "filesystem_diff",
    ],
    "arbitrary_file_access": [
        "resolved_filesystem_path",
        "sensitive_path_access",
        "filesystem_observation",
    ],
    "arbitrary_file_write": [
        "resolved_filesystem_path",
        "write_operation",
        "filesystem_diff",
    ],
    "config_tampering": [
        "config_key_value",
        "state_diff",
        "persistence_replay",
    ],
    "auth_bypass": [
        "auth_state",
        "privileged_sink_reachability",
        "real_firmware_replay",
    ],
    "ssrf_network_side_effect": [
        "network_destination",
        "destination_input_influence",
        "network_effect_replay",
    ],
    "resource_exhaustion": [
        "timeout_or_oom",
        "rss_growth",
        "harness_artifact_exclusion",
    ],
    "information_leak": [
        "sensitive_source",
        "output_sample",
        "real_firmware_replay",
    ],
}


def _sink_metadata_from_contract(contract: Dict[str, Any]) -> Dict[str, Any]:
    sink_obj = contract.get("sink") if isinstance(contract.get("sink"), dict) else {}
    binary = contract.get("binary_evidence") if isinstance(contract.get("binary_evidence"), dict) else {}
    binary_sink = binary.get("sink") if isinstance(binary.get("sink"), dict) else {}
    metadata: Dict[str, Any] = {}
    for source in (sink_obj, binary_sink):
        for key in (
            "category",
            "danger_level",
            "vulnerability_classes",
            "observation_policy",
            "evidence_requirements",
            "harness_guidance",
            "seed_tags",
            "wrapped_sink",
        ):
            if key not in metadata and source.get(key) not in (None, "", []):
                metadata[key] = source.get(key)
    if not metadata.get("vulnerability_classes"):
        name = _contract_name(contract.get("sink"))
        match = _lookup_sink_spec(name)
        if match:
            _, spec = match
            metadata.update(copy.deepcopy(spec))
    return metadata


def _contract_function_names(contract: Dict[str, Any]) -> List[str]:
    names: List[str] = []
    for raw in contract.get("call_path") or []:
        name = str(raw.get("name") if isinstance(raw, dict) else raw or "").strip()
        if name and name not in names:
            names.append(name)
    for item in contract.get("semantic_obligations") or []:
        if isinstance(item, dict):
            name = str(item.get("function") or item.get("name") or "").strip()
            if name and name not in names:
                names.append(name)
    return names


def _detect_format_to_execution_sink(contract: Dict[str, Any], source_text: str, sink_name: str) -> str:
    if sink_name not in FORMAT_WRAPPER_SINKS or not source_text:
        return ""
    bodies: List[str] = []
    for name in _contract_function_names(contract):
        body = _extract_c_function_body(source_text, name)
        if body:
            bodies.append(body)
    if not bodies:
        bodies = [source_text]
    for body in bodies:
        masked = _mask_c_comments_and_strings(body)
        if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(sink_name)}\s*\(", masked):
            continue
        for execution_sink in EXECUTION_SINK_PRIORITY:
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(execution_sink)}\s*\(", masked):
                return execution_sink
    return ""


def _normalize_vulnerability_model(
    contract: Dict[str, Any],
    metadata: Dict[str, Any],
    source_text: str = "",
) -> Dict[str, Any]:
    sink_name = _contract_name(contract.get("sink"))
    original_classes = [str(c) for c in metadata.get("vulnerability_classes") or [] if str(c).strip()]
    wrapped_sink = str(metadata.get("wrapped_sink") or "").strip()
    effective_sink = wrapped_sink if wrapped_sink in SINK_DB else sink_name
    classification_source = "sink_metadata"
    sink_chain = [sink_name]

    remapped = _detect_format_to_execution_sink(contract, source_text, sink_name)
    if remapped:
        effective_sink = remapped
        sink_chain = [sink_name, remapped]
        classification_source = "deterministic_format_to_execution_wrapper"
        exec_spec = SINK_DB[remapped]
        metadata = {
            **metadata,
            "category": exec_spec.get("category", metadata.get("category", "")),
            "danger_level": exec_spec.get("danger_level", metadata.get("danger_level", "")),
            "vulnerability_classes": list(exec_spec.get("vulnerability_classes") or []),
            "observation_policy": exec_spec.get("observation_policy", metadata.get("observation_policy", "")),
            "evidence_requirements": list(exec_spec.get("evidence_requirements") or []),
            "harness_guidance": list(exec_spec.get("harness_guidance") or []),
            "seed_tags": list(exec_spec.get("seed_tags") or []),
        }
    elif wrapped_sink:
        sink_chain = [sink_name, wrapped_sink]
        classification_source = "wrapped_sink_metadata"

    return {
        "metadata": metadata,
        "effective_sink": effective_sink,
        "original_sink": sink_name,
        "sink_chain": sink_chain,
        "classification_source": classification_source,
        "original_classes": original_classes,
    }


def _build_vulnerability_model(contract: Dict[str, Any], source_text: str = "") -> Dict[str, Any]:
    metadata = _sink_metadata_from_contract(contract)
    normalized = _normalize_vulnerability_model(contract, metadata, source_text)
    metadata = normalized["metadata"]
    classes = [str(c) for c in metadata.get("vulnerability_classes") or [] if str(c).strip()]
    required_observations = []
    for cls in classes:
        for item in VULNERABILITY_OBSERVATION_MAP.get(cls, []):
            if item not in required_observations:
                required_observations.append(item)
    return {
        "classes": classes,
        "primary_class": classes[0] if classes else "",
        "effective_sink": normalized["effective_sink"],
        "original_sink": normalized["original_sink"],
        "sink_chain": normalized["sink_chain"],
        "classification_source": normalized["classification_source"],
        "original_classes": normalized["original_classes"],
        "category": metadata.get("category", ""),
        "danger_level": metadata.get("danger_level", ""),
        "observation_policy": metadata.get("observation_policy", ""),
        "evidence_requirements": list(metadata.get("evidence_requirements") or []),
        "required_observations": required_observations,
        "harness_guidance": list(metadata.get("harness_guidance") or []),
        "seed_tags": list(metadata.get("seed_tags") or []),
        "wrapped_sink": metadata.get("wrapped_sink", ""),
    }


def _build_sink_observation_policy(sink: str, vulnerability_model: Dict[str, Any]) -> List[Dict[str, Any]]:
    classes = set(vulnerability_model.get("classes") or [])
    guidance = list(vulnerability_model.get("harness_guidance") or [])
    requirements = list(vulnerability_model.get("evidence_requirements") or [])
    required_observations = list(vulnerability_model.get("required_observations") or [])
    observations = []
    policy = str(vulnerability_model.get("observation_policy") or "")
    effective_sink = str(vulnerability_model.get("effective_sink") or sink)
    original_sink = str(vulnerability_model.get("original_sink") or sink)

    def record(base: Dict[str, Any]) -> Dict[str, Any]:
        base["sink"] = effective_sink
        if original_sink and original_sink != effective_sink:
            base["original_sink"] = original_sink
        return base

    if "command_injection" in classes:
        observations.append(record(
            {
                "vulnerability_class": "command_injection",
                "policy": policy or "intercept_and_record_argument",
                "bug_condition": "attacker_controlled_command_reaches_execution_sink",
                "evidence": requirements or COMMAND_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "block_host_execution",
            }
        ))
    if classes.intersection({"path_traversal", "arbitrary_file_access", "arbitrary_file_write"}):
        observations.append(record(
            {
                "vulnerability_class": "path_traversal",
                "policy": policy or "filesystem_path_hook",
                "bug_condition": "attacker_controlled_path_crosses_firmware_policy_boundary",
                "evidence": requirements or FILE_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "redirect_to_worker_filesystem_sandbox",
            }
        ))
    if "config_tampering" in classes:
        observations.append(record(
            {
                "vulnerability_class": "config_tampering",
                "policy": policy or "config_state_hook",
                "bug_condition": "attacker_controlled_key_or_value_mutates_firmware_configuration",
                "evidence": requirements or CONFIG_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "record_state_diff_in_worker_sandbox",
            }
        ))
    if "ssrf_network_side_effect" in classes:
        observations.append(record(
            {
                "vulnerability_class": "ssrf_network_side_effect",
                "policy": policy or "network_destination_hook",
                "bug_condition": "attacker_controlled_destination_reaches_network_sink",
                "evidence": requirements or NETWORK_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "block_real_external_network",
            }
        ))
    if "format_string" in classes:
        observations.append(record(
            {
                "vulnerability_class": "format_string",
                "policy": policy or "format_argument_hook",
                "bug_condition": "attacker_controlled_format_string_reaches_format_sink",
                "evidence": requirements or FORMAT_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "record_format_argument",
            }
        ))
    if "memory_corruption" in classes:
        observations.append(record(
            {
                "vulnerability_class": "memory_corruption",
                "policy": policy or "sanitizer_crash",
                "bug_condition": "sanitizer_crash_in_firmware_logic_with_input_control",
                "evidence": requirements or MEMORY_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "preserve_crash_artifacts",
            }
        ))
    if "resource_exhaustion" in classes:
        observations.append(record(
            {
                "vulnerability_class": "resource_exhaustion",
                "policy": policy or "resource_and_runtime_monitor",
                "bug_condition": "timeout_oom_or_resource_growth_in_firmware_logic",
                "evidence": requirements or RESOURCE_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "record_timeout_rss_and_runtime",
            }
        ))
    if "information_leak" in classes:
        observations.append(record(
            {
                "vulnerability_class": "information_leak",
                "policy": policy or "output_sink_hook",
                "bug_condition": "sensitive_source_reaches_observable_output",
                "evidence": requirements or INFOLEAK_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "record_output_sample",
            }
        ))
    if "auth_bypass" in classes:
        observations.append(record(
            {
                "vulnerability_class": "auth_bypass",
                "policy": policy or "auth_decision_observation",
                "bug_condition": "privileged_sink_reached_without_valid_auth_state",
                "evidence": requirements or AUTH_EVIDENCE,
                "required_observations": required_observations,
                "harness_guidance": guidance,
                "side_effect_policy": "require_real_firmware_replay",
            }
        ))
    return observations


def run_agent45_state_modeler(input_data: Dict[str, Any], phase_dir: Path) -> Tuple[bool, Dict[str, Any], str]:
    agent_dir = phase_dir / "agent45_state_modeler"
    agent_dir.mkdir(parents=True, exist_ok=True)
    output_dir = Path(str(input_data.get("output_dir") or ".")).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    contract = input_data.get("selected_contract")
    if not isinstance(contract, dict):
        contracts = input_data.get("semantic_contracts") or []
        contract = contracts[0] if contracts and isinstance(contracts[0], dict) else {}

    source_text, read_paths = _read_text_files(input_data.get("source_files") or [])
    contract_text = json.dumps(contract, ensure_ascii=False)
    scan_text = source_text + "\n" + contract_text

    env_names = list(dict.fromkeys(GETENV_RE.findall(scan_text)))
    input_kind = str((contract.get("input_channel") or {}).get("kind") or "").lower()
    if any(k in input_kind for k in ("http", "cgi", "environment")):
        for name in ("REQUEST_METHOD", "CONTENT_TYPE", "CONTENT_LENGTH", "QUERY_STRING", "HTTP_COOKIE", "HTTP_SOAPACTION"):
            if name not in env_names:
                env_names.append(name)
    environment_variables = [
        {
            "name": name,
            "default": ENV_DEFAULTS.get(name, ""),
            "source": "binary_getenv" if name in GETENV_RE.findall(source_text) else "contract_input_channel",
            "required": name in {"REQUEST_METHOD", "QUERY_STRING", "HTTP_SOAPACTION"} or name in GETENV_RE.findall(source_text),
            "fuzzable": name in {"QUERY_STRING", "HTTP_COOKIE", "HTTP_SOAPACTION"},
        }
        for name in env_names
    ]

    paths = list(dict.fromkeys(FIRMWARE_PATH_RE.findall(scan_text)))
    filesystem_fixtures = []
    path_remaps = []
    seen_prefixes = set()
    for firmware_path in paths:
        clean = firmware_path.rstrip("\\")
        role = _classify_fixture_role(clean)
        fuzzable = _fixture_fuzzable(clean, role, contract, source_text)
        state_class = _fixture_state_class(clean, role, fuzzable)
        sandbox_root = _fixture_sandbox_root(state_class)
        root_dir = "fs_ro" if sandbox_root == "ro" else "fs_workers/__worker__"
        host_rel = root_dir + clean if clean.startswith("/") else root_dir + "/" + clean
        fuzz_source_reason = (
            "runtime_override_evidence"
            if fuzzable
            else "state_fixture_only_no_runtime_override_evidence"
        )
        fixture = {
            "firmware_path": clean,
            "host_path": str(output_dir / host_rel),
            "role": role,
            "state_class": state_class,
            "sandbox_root": sandbox_root,
            "required": role != "runtime_scratch_state",
            "fuzzable": fuzzable,
            "fuzz_source": fuzzable,
            "fuzz_source_reason": fuzz_source_reason,
        }
        if fuzzable:
            fixture["fuzz_source_requires_runtime_override"] = True
        filesystem_fixtures.append(fixture)
        parts = [p for p in Path(clean).parts if p != "/"]
        prefix = "/" + "/".join(parts[:2]) if len(parts) >= 2 else str(Path(clean).parent)
        if prefix and prefix not in seen_prefixes:
            seen_prefixes.add(prefix)
            path_remaps.append(
                {
                    "firmware_prefix": prefix,
                    "host_prefix": str(output_dir / ("fs_workers/__worker__" + prefix)),
                    "rw_host_prefix": str(output_dir / ("fs_workers/__worker__" + prefix)),
                    "ro_host_prefix": str(output_dir / ("fs_ro" + prefix)),
                    "mode": "isolated_tmp" if prefix.startswith("/tmp") or prefix.startswith("/var/run") else "read_write",
                    "access_policy": "mode_sensitive_worker_rw_shared_ro",
                    "read_resolution_order": ["worker_rw", "shared_ro"],
                    "write_resolution": "worker_rw",
                }
            )

    input_channels = []
    deliveries = (contract.get("input_channel") or {}).get("delivery") or []
    for delivery in deliveries:
        input_channels.append(
            {
                "kind": delivery,
                "semantic_role": input_kind or "external_input",
                "fuzz_source": delivery in {"stdin", "envp", "socket_shim", "argv_path", "bytes"},
            }
        )
    for env in environment_variables:
        if env.get("fuzzable"):
            input_channels.append(
                {
                    "kind": "environment",
                    "name": env["name"],
                    "semantic_role": "request_metadata",
                    "fuzz_source": True,
                }
            )
    for fixture in filesystem_fixtures:
        if fixture.get("fuzzable"):
            input_channels.append(
                {
                    "kind": "file",
                    "path": fixture["firmware_path"],
                    "semantic_role": fixture["role"],
                    "fuzz_source": True,
                    "requires_runtime_override_evidence": True,
                }
            )
    if not input_channels:
        input_channels.append({"kind": "bytes", "semantic_role": "opaque_external_input", "fuzz_source": True})

    sink = _contract_name(contract.get("sink"))
    vulnerability_model = _build_vulnerability_model(contract, source_text)
    sink_observation = _build_sink_observation_policy(sink, vulnerability_model)

    warnings = []
    if not source_text:
        warnings.append("No reconstructed source text could be read; state model is based on contract evidence only.")
    if "file" in input_kind and not filesystem_fixtures:
        warnings.append("Input channel suggests file state, but no firmware paths were recovered from sources/contracts.")
    if vulnerability_model.get("classes") and not sink_observation:
        warnings.append("Sink has vulnerability classes but no observation policy.")

    filesystem_sandbox_policy = _build_filesystem_sandbox_policy(output_dir, filesystem_fixtures, path_remaps)
    model = {
        "contract_id": str(contract.get("contract_id") or ""),
        "entry": _contract_name(contract.get("entry")),
        "sink": sink,
        "effective_sink": vulnerability_model.get("effective_sink", sink),
        "original_sink": vulnerability_model.get("original_sink", sink),
        "environment_variables": environment_variables,
        "filesystem_fixtures": filesystem_fixtures,
        "path_remaps": path_remaps,
        "filesystem_sandbox_policy": filesystem_sandbox_policy,
        "input_channels": input_channels,
        "vulnerability_model": vulnerability_model,
        "sink_observation": sink_observation,
        "reset_policy": {
            "reset_before_each_testcase": True,
            "restore_files": [
                f["firmware_path"]
                for f in filesystem_fixtures
                if f.get("required") and f.get("sandbox_root") == "rw"
            ],
            "clear_paths": sorted({r["firmware_prefix"] for r in path_remaps if r.get("mode") == "isolated_tmp"}),
            "preserve_shared_ro_fixtures": True,
        },
        "warnings": warnings,
        "evidence": {
            "source_files_read": read_paths,
            "input_channel": contract.get("input_channel", {}),
            "semantic_obligation_count": len(contract.get("semantic_obligations") or []),
            "vulnerability_model": vulnerability_model,
        },
    }

    model_path = agent_dir / "firmware_state_model.json"
    model_path.write_text(json.dumps(model, indent=2, ensure_ascii=False), encoding="utf-8")
    report_path = agent_dir / "state_model_report.md"
    report_path.write_text(
        "\n".join(
            [
                "# Firmware State Model",
                "",
                f"- Contract: `{model['contract_id']}`",
                f"- Entry: `{model['entry']}`",
                f"- Sink: `{model['sink']}`",
                f"- Environment variables: {len(environment_variables)}",
                f"- Filesystem fixtures: {len(filesystem_fixtures)}",
                f"- Filesystem sandbox: {filesystem_sandbox_policy['method'] if filesystem_sandbox_policy['enabled'] else 'none'}",
                f"- Input channels: {len(input_channels)}",
                f"- Sink observations: {len(sink_observation)}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    output = {
        "status": "success",
        "firmware_state_model_path": str(model_path),
        "state_model_report": str(report_path),
        "contract_id": model["contract_id"],
        "state_model_summary": {
            "environment_variable_count": len(environment_variables),
            "filesystem_fixture_count": len(filesystem_fixtures),
            "input_channel_count": len(input_channels),
            "sink_observation_count": len(sink_observation),
            "filesystem_sandbox_enabled": bool(filesystem_sandbox_policy.get("enabled")),
        },
        "state_warnings": warnings,
    }
    return True, output, json.dumps(output, indent=2, ensure_ascii=False)


def _agent7_selected_contract(input_data: Dict[str, Any]) -> Dict[str, Any]:
    selected = input_data.get("selected_contract")
    if isinstance(selected, dict) and selected.get("contract_id"):
        return selected
    contracts = input_data.get("semantic_contracts")
    if isinstance(contracts, list):
        for contract in contracts:
            if isinstance(contract, dict) and contract.get("contract_id"):
                return contract
    return {}


def _agent7_binding_channel_id(binding: Dict[str, Any]) -> str:
    for key in ("channel_id", "key", "source", "channel", "segment"):
        value = str(binding.get(key) or "").strip()
        if value:
            return value
    return ""


def _agent7_binding_is_state_only(binding: Dict[str, Any]) -> bool:
    values = [
        binding.get("kind"),
        binding.get("type"),
        binding.get("segment"),
        binding.get("channel"),
        binding.get("source"),
    ]
    text = " ".join(str(value or "").lower() for value in values)
    return any(
        token in text
        for token in (
            "file_fixture",
            "filesystem_fixture",
            "filesystem",
            "runtime_file",
            "fixture_file",
        )
    )


def _agent7_binding_value_limit(binding: Dict[str, Any], abi: Dict[str, Any]) -> int:
    candidates: List[Any] = []
    for key in ("max_length", "max_bytes", "max_value_bytes", "capacity", "cap"):
        candidates.append(binding.get(key))
    segment_name = str(binding.get("segment") or "")
    for segment in abi.get("segments") or []:
        if not isinstance(segment, dict):
            continue
        if str(segment.get("name") or segment.get("kind") or "") == segment_name:
            for key in ("max_length", "max_bytes", "max_value_bytes", "capacity", "cap"):
                candidates.append(segment.get(key))
    rules = abi.get("parser_rules") if isinstance(abi.get("parser_rules"), dict) else {}
    for key in ("max_value_length", "max_entry_value_length", "max_segment_bytes", "max_payload_bytes"):
        candidates.append(rules.get(key))
    pipeline_defaults = load_pipeline_config().get("defaults", {})
    default_limit = int(pipeline_defaults.get("agent7_max_poc_payload_bytes", 4096))
    for raw in candidates:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0:
            return value
    return max(1, default_limit)


def _agent7_controllable_inputs_from_abi(abi: Dict[str, Any]) -> List[Dict[str, Any]]:
    bindings = []
    for binding in abi.get("bindings") or []:
        if not isinstance(binding, dict) or _agent7_binding_is_state_only(binding):
            continue
        channel_id = _agent7_binding_channel_id(binding)
        if not channel_id:
            continue
        segment = str(binding.get("segment") or binding.get("channel") or "")
        forbidden = ["00"] if segment in {"env_block", "env_fields", "argv", "nul_terminated_fields"} else []
        compact = {
            "channel_id": channel_id,
            "source": str(binding.get("source") or ""),
            "channel": str(binding.get("channel") or ""),
            "segment": segment,
            "key": str(binding.get("key") or ""),
            "aliases": [str(item) for item in binding.get("aliases") or [] if str(item).strip()],
            "value_type": str(binding.get("value_type") or "string"),
            "encoding": str(binding.get("encoding") or "utf-8"),
            "max_length": _agent7_binding_value_limit(binding, abi),
            "truncation": str(binding.get("truncation") or (abi.get("parser_rules") or {}).get("truncation") or ""),
            "forbidden_bytes": forbidden,
        }
        bindings.append({key: value for key, value in compact.items() if value not in (None, "", [], {})})
    return bindings


def _agent7_state_preconditions(state_model: Dict[str, Any], controllable_inputs: List[Dict[str, Any]]) -> Dict[str, Any]:
    controlled_names = {
        str(item.get("key") or item.get("source") or item.get("channel_id") or "").lower()
        for item in controllable_inputs
    }
    defaults = []
    state_only = []
    for item in state_model.get("environment_variables") or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        name = str(item.get("name") or "")
        compact = _compact_nonempty(item, ("name", "default", "required", "source", "role"))
        if name.lower() in controlled_names:
            continue
        defaults.append(compact)
        state_only.append({"kind": "environment_default", "name": name})

    fixtures = []
    for item in state_model.get("filesystem_fixtures") or []:
        if not isinstance(item, dict):
            continue
        compact = _compact_nonempty(
            item,
            ("firmware_path", "host_path", "role", "state_class", "sandbox_root", "required", "fuzzable"),
        )
        if compact:
            fixtures.append(compact)
            if compact.get("firmware_path"):
                state_only.append({"kind": "filesystem_fixture", "path": compact["firmware_path"]})

    return {
        key: value
        for key, value in {
            "required_defaults": defaults,
            "required_fixtures": fixtures,
            "not_fuzz_controlled": state_only,
        }.items()
        if value not in (None, "", [], {})
    }


def _agent7_needs_source_windows(
    controllable_inputs: List[Dict[str, Any]],
    contract: Dict[str, Any],
    hypothesis: Dict[str, Any],
) -> bool:
    confidence = str(hypothesis.get("confidence") or "").lower()
    has_chain = bool(hypothesis.get("chain") or contract.get("call_path"))
    has_sink_expr = bool(hypothesis.get("sink_argument_expression") or hypothesis.get("transformations"))
    return not controllable_inputs or not has_chain or not has_sink_expr or confidence in {"", "low", "unknown"}


def _agent7_source_windows(input_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    source_files = [str(path) for path in input_data.get("source_files", []) if str(path).strip()]
    pipeline_defaults = load_pipeline_config().get("defaults", {})
    max_files = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT7_MAX_SOURCE_SNIPPETS",
            int(pipeline_defaults.get("agent7_max_source_snippets", 6)),
        ),
    )
    max_chars = max(
        200,
        _config_int(
            "PIPELINE",
            "AGENT7_MAX_SOURCE_SNIPPET_CHARS",
            int(pipeline_defaults.get("agent7_max_source_snippet_chars", 1500)),
        ),
    )
    windows = []
    for raw_path in source_files[:max_files]:
        path = Path(raw_path).expanduser()
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        windows.append({"file": str(path), "text": _extract_semantic_evidence_window(text, max_chars)})
    return windows


def _agent7_infer_path_guard_defaults(input_data: Dict[str, Any]) -> Dict[str, Any]:
    """Infer simple channel guard values needed to reach the target path.

    This is intentionally lightweight.  It handles common reconstructed C
    shapes such as:

        v = firmfuzz_getenv("HTTP_ST");
        if (!strncmp(v, "ssdp:all", 8)) ...
        if (!strncmp(v, "urn:", 4) && strstr(v, ":service:")) ...

    The result is seed-generation guidance, not a proof of reachability.
    """
    source_files = [Path(str(path)).expanduser() for path in input_data.get("source_files") or [] if str(path).strip()]
    var_to_env: Dict[str, str] = {}
    prefix_guards: Dict[str, List[str]] = {}
    contains_guards: Dict[str, List[str]] = {}
    exact_guards: Dict[str, List[str]] = {}
    for path in source_files:
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in re.finditer(
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:firmfuzz_)?getenv\s*\(\s*\"([^\"]+)\"\s*\)",
            text,
        ):
            var_to_env[match.group(1)] = match.group(2)
        for match in re.finditer(
            r"\bstrncmp\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*\"([^\"]+)\"\s*,",
            text,
        ):
            env_name = var_to_env.get(match.group(1))
            literal = match.group(2)
            if env_name and literal:
                prefix_guards.setdefault(env_name, [])
                if literal not in prefix_guards[env_name]:
                    prefix_guards[env_name].append(literal)
        for match in re.finditer(
            r"\bstrcmp\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*\"([^\"]+)\"\s*\)",
            text,
        ):
            env_name = var_to_env.get(match.group(1))
            literal = match.group(2)
            if env_name and literal:
                exact_guards.setdefault(env_name, [])
                if literal not in exact_guards[env_name]:
                    exact_guards[env_name].append(literal)
        for match in re.finditer(
            r"\bstrstr\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*\"([^\"]+)\"\s*\)",
            text,
        ):
            env_name = var_to_env.get(match.group(1))
            literal = match.group(2)
            if env_name and literal:
                contains_guards.setdefault(env_name, [])
                if literal not in contains_guards[env_name]:
                    contains_guards[env_name].append(literal)

    env_defaults: Dict[str, Dict[str, Any]] = {}
    guard_records: List[Dict[str, Any]] = []
    for env_name in sorted(set(prefix_guards) | set(exact_guards)):
        alternatives: List[Dict[str, str]] = []
        for literal in prefix_guards.get(env_name, []):
            if literal == "urn:" and contains_guards.get(env_name):
                for contains in contains_guards.get(env_name, []):
                    alternatives.append({
                        "type": "prefix_contains",
                        "prefix": literal,
                        "contains": contains,
                    })
            else:
                alternatives.append({"type": "prefix", "prefix": literal})
        for literal in exact_guards.get(env_name, []):
            alternatives.append({"type": "exact", "value": literal})
        if not alternatives:
            continue
        default_value = ""
        for alt in alternatives:
            if alt.get("type") == "prefix":
                default_value = str(alt.get("prefix") or "")
                break
            if alt.get("type") == "exact":
                default_value = str(alt.get("value") or "")
                break
        if not default_value:
            first = alternatives[0]
            default_value = str(first.get("prefix") or "urn:") + "firmfuzz" + str(first.get("contains") or ":service:") + "1"
        item = {
            "channel_id": env_name,
            "default_value": default_value,
            "alternatives": alternatives,
            "source": "reconstructed_source_guard_scan",
        }
        env_defaults[env_name] = item
        guard_records.append(item)
    return {
        key: value
        for key, value in {
            "env_defaults": env_defaults,
            "guards": guard_records,
        }.items()
        if value not in (None, "", [], {})
    }


def _agent7_value_satisfies_guard(value: bytes, guard: Dict[str, Any]) -> bool:
    alternatives = guard.get("alternatives") if isinstance(guard.get("alternatives"), list) else []
    if not alternatives and guard.get("default_value"):
        alternatives = [{"type": "prefix", "prefix": str(guard.get("default_value") or "")}]
    for alt in alternatives:
        if not isinstance(alt, dict):
            continue
        kind = str(alt.get("type") or "")
        if kind == "prefix":
            prefix = str(alt.get("prefix") or "").encode("utf-8", errors="replace")
            if prefix and value.startswith(prefix):
                return True
        elif kind == "exact":
            exact = str(alt.get("value") or "").encode("utf-8", errors="replace")
            if exact and value == exact:
                return True
        elif kind == "prefix_contains":
            prefix = str(alt.get("prefix") or "").encode("utf-8", errors="replace")
            contains = str(alt.get("contains") or "").encode("utf-8", errors="replace")
            if prefix and contains and value.startswith(prefix) and contains in value:
                return True
    return False


def _agent7_shell_meta_offset(value: bytes) -> int:
    offsets = [idx for idx in (value.find(bytes([ch])) for ch in b";|&`$<>\n") if idx >= 0]
    return min(offsets) if offsets else -1


def _agent7_guarded_value(value: bytes, guard: Dict[str, Any]) -> bytes:
    default = str(guard.get("default_value") or "").encode("utf-8", errors="replace")
    if not default:
        return value
    if _agent7_value_satisfies_guard(value, guard):
        return value
    meta_at = _agent7_shell_meta_offset(value)
    if meta_at >= 0:
        return default + value[meta_at:]
    return default


def _agent7_binding_for_env_key(abi: Dict[str, Any], key: str) -> Optional[Dict[str, Any]]:
    for binding in abi.get("bindings") or []:
        if not isinstance(binding, dict) or _agent7_binding_is_state_only(binding):
            continue
        if binding.get("segment") not in {"env_block", "env_fields"}:
            continue
        if str(binding.get("key") or binding.get("source") or "").lower() == str(key).lower():
            return binding
    return None


def _agent7_apply_path_guard_defaults(
    abi: Dict[str, Any],
    env_values: Dict[str, bytes],
    bindings_used: List[Dict[str, Any]],
    path_guard_info: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    if not env_values or not isinstance(path_guard_info, dict):
        return []
    guards = path_guard_info.get("env_defaults") if isinstance(path_guard_info.get("env_defaults"), dict) else {}
    fixups: List[Dict[str, Any]] = []
    for key, guard in guards.items():
        if not isinstance(guard, dict):
            continue
        binding = _agent7_binding_for_env_key(abi, str(key))
        if not binding:
            continue
        key_name = str(binding.get("key") or binding.get("source") or key)
        old_value = env_values.get(key_name)
        if old_value is None:
            new_value = str(guard.get("default_value") or "").encode("utf-8", errors="replace")
            if not new_value:
                continue
            env_values[key_name] = new_value
            if binding not in bindings_used:
                bindings_used.append(binding)
            fixups.append({
                "key": key_name,
                "action": "added_required_path_guard",
                "value": new_value.decode("utf-8", errors="backslashreplace"),
            })
            continue
        if _agent7_value_satisfies_guard(old_value, guard):
            continue
        new_value = _agent7_guarded_value(old_value, guard)
        if new_value != old_value:
            env_values[key_name] = new_value
            fixups.append({
                "key": key_name,
                "action": "rewrote_unsatisfied_path_guard",
                "old_value": old_value.decode("utf-8", errors="backslashreplace"),
                "value": new_value.decode("utf-8", errors="backslashreplace"),
            })
    return fixups


def _agent7_llm_input(input_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build a logical seed prompt view; ABI framing stays deterministic."""
    contract = _agent7_selected_contract(input_data)
    sink = contract.get("sink") if isinstance(contract.get("sink"), dict) else {}
    likelihood = contract.get("vulnerability_likelihood") if isinstance(contract.get("vulnerability_likelihood"), dict) else {}
    hypothesis = contract.get("input_dependency_hypothesis") if isinstance(contract.get("input_dependency_hypothesis"), dict) else {}
    abi = _agent7_harness_seed_abi(input_data)
    state_model = resolve_firmware_state_model(input_data, input_data)
    vulnerability_model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    classes = vulnerability_model.get("classes") if isinstance(vulnerability_model.get("classes"), list) else []
    if not classes:
        classes = sink.get("vulnerability_classes") if isinstance(sink.get("vulnerability_classes"), list) else []
    primary_class = str(vulnerability_model.get("primary_class") or (classes[0] if classes else ""))
    effective_sink = str(vulnerability_model.get("effective_sink") or sink.get("name") or sink.get("function") or "")
    original_sink = str(vulnerability_model.get("original_sink") or sink.get("name") or sink.get("function") or "")
    sink_observations = state_model.get("sink_observation") if isinstance(state_model.get("sink_observation"), list) else []
    bug_condition = str(vulnerability_model.get("bug_condition") or "")
    if not bug_condition:
        for observation in sink_observations:
            if isinstance(observation, dict) and observation.get("bug_condition"):
                bug_condition = str(observation.get("bug_condition"))
                break
    controllable_inputs = _agent7_controllable_inputs_from_abi(abi)
    pipeline_defaults = load_pipeline_config().get("defaults", {})
    seed_config = load_agent_config("agent7_seed_generator")
    deterministic_families = [
        str(item.get("kind"))
        for item in seed_config.get("deterministic_seeds") or []
        if isinstance(item, dict) and item.get("kind")
    ]
    path_semantics = {
        key: value
        for key, value in {
            "source_to_sink_chain": copy.deepcopy(hypothesis.get("chain") or contract.get("call_path") or []),
            "guard_constraints": copy.deepcopy(
                hypothesis.get("guards")
                or hypothesis.get("path_constraints")
                or hypothesis.get("required_conditions")
                or []
            ),
            "transformations": copy.deepcopy(hypothesis.get("transformations") or []),
            "sink_argument_expression": copy.deepcopy(hypothesis.get("sink_argument_expression") or ""),
            "confidence": str(hypothesis.get("confidence") or ""),
        }.items()
        if value not in (None, "", [], {})
    }
    inferred_path_guards = _agent7_infer_path_guard_defaults(input_data)
    if inferred_path_guards.get("guards"):
        path_semantics["inferred_path_guards"] = inferred_path_guards["guards"]
    view = {
        "input_view_version": PROMPT_INPUT_VIEW_VERSION,
        "contract_id": contract.get("contract_id", ""),
        "vulnerability_target": {
            key: value
            for key, value in {
                "primary_class": primary_class,
                "classes": [str(item) for item in classes],
                "effective_sink": effective_sink,
                "original_sink": original_sink,
                "sink_chain": copy.deepcopy(vulnerability_model.get("sink_chain") or []),
                "target_argument": str(vulnerability_model.get("target_argument") or ("command" if primary_class == "command_injection" else "")),
                "bug_condition": bug_condition,
                "required_observations": [
                    _compact_nonempty(item, ("sink", "argument", "bug_condition", "expected_marker", "policy"))
                    for item in sink_observations
                    if isinstance(item, dict)
                ],
            }.items()
            if value not in (None, "", [], {})
        },
        "controllable_inputs": controllable_inputs,
        "path_semantics": path_semantics,
        "state_preconditions": _agent7_state_preconditions(state_model, controllable_inputs),
        "seed_strategy": {
            "max_suggestions": int(pipeline_defaults.get("agent7_max_poc_seeds", 8)),
            "max_value_bytes": int(pipeline_defaults.get("agent7_max_poc_payload_bytes", 4096)),
            "deterministic_families": deterministic_families,
            "logical_values_only": True,
        },
        "positive_evidence": likelihood.get("positive_evidence", []),
    }
    if _agent7_needs_source_windows(controllable_inputs, contract, hypothesis):
        view["evidence_windows"] = _agent7_source_windows(input_data)
    return view


def _decode_agent7_seed(suggestion: Dict[str, Any]) -> Optional[bytes]:
    encoding = str(suggestion.get("encoding") or "utf-8").lower()
    data = suggestion.get("data")
    if not isinstance(data, str) or not data:
        return None
    try:
        if encoding in {"utf-8", "utf8", "text"}:
            return data.encode("utf-8")
        if encoding == "hex":
            return bytes.fromhex(data)
        if encoding == "base64":
            return base64.b64decode(data, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    return None


def _agent7_default_harness_seed_abi(input_data: Dict[str, Any]) -> Dict[str, Any]:
    state_model = resolve_firmware_state_model(input_data, input_data)
    env_names = [
        str(item.get("name"))
        for item in state_model.get("environment_variables", [])
        if isinstance(item, dict) and item.get("name")
    ]
    input_channel = {}
    contract = _agent7_selected_contract(input_data)
    if isinstance(contract.get("input_channel"), dict):
        input_channel = contract.get("input_channel") or {}
    kind = str(input_channel.get("kind") or "").lower()
    if env_names or "env" in kind or "environment" in kind:
        layout_kind = "env_block_then_stdin"
        segments = [
            {"name": "env_block", "kind": "env_block", "order": 0},
            {"name": "stdin", "kind": "stdin", "order": 1},
        ]
        bindings = [
            {
                "source": name,
                "channel": "environment",
                "segment": "env_block",
                "key": name,
                "aliases": _env_key_aliases(name),
            }
            for name in env_names
        ]
        status = "fallback_from_state_model"
    else:
        layout_kind = "stdin_only"
        segments = [{"name": "stdin", "kind": "stdin", "order": 0}]
        bindings = [{
            "source": "stdin",
            "channel": "stdin",
            "segment": "stdin",
            "aliases": ["stdin", "body", "request_body", "payload"],
        }]
        status = "fallback_stdin_only"
    return {
        "version": 1,
        "layout_kind": layout_kind,
        "segments": segments,
        "bindings": bindings,
        "parser_rules": {"file_fixtures_policy": "firmware_state_model_only"},
        "evidence": {"fallback": True, "filesystem_fixtures_excluded_from_seed_abi": True},
        "status": status,
    }


def _agent7_harness_seed_abi(input_data: Dict[str, Any]) -> Dict[str, Any]:
    abi = input_data.get("harness_seed_abi")
    if isinstance(abi, dict) and abi.get("layout_kind"):
        return copy.deepcopy(abi)
    return _agent7_default_harness_seed_abi(input_data)


def _binding_matches(binding: Dict[str, Any], channel: str) -> bool:
    needle = str(channel or "").strip().lower()
    if not needle:
        return False
    candidates = [
        binding.get("source"),
        binding.get("channel"),
        binding.get("key"),
        binding.get("segment"),
    ] + list(binding.get("aliases") or [])
    return any(str(item or "").strip().lower() == needle for item in candidates)


def _find_abi_binding(abi: Dict[str, Any], channel: str) -> Optional[Dict[str, Any]]:
    for binding in abi.get("bindings") or []:
        if isinstance(binding, dict) and _binding_matches(binding, channel):
            return binding
    return None


def _http_header_values(data: bytes) -> Dict[str, bytes]:
    text = data.decode("latin-1", errors="ignore")
    headers: Dict[str, bytes] = {}
    for raw_line in re.split(r"\r?\n", text):
        if ":" not in raw_line:
            continue
        name, value = raw_line.split(":", 1)
        norm = name.strip().lower()
        if norm and norm not in headers:
            headers[norm] = value.strip().encode("latin-1", errors="replace")
    return headers


def _suggestion_channel_values(suggestion: Dict[str, Any]) -> List[Dict[str, Any]]:
    values = suggestion.get("channel_values")
    if isinstance(values, list):
        return [item for item in values if isinstance(item, dict)]
    return []


def _decode_channel_value(item: Dict[str, Any]) -> Optional[bytes]:
    encoding = str(item.get("encoding") or "utf-8").lower()
    data = item.get("value", item.get("data"))
    if isinstance(data, bytes):
        return data
    if not isinstance(data, str) or not data:
        return None
    try:
        if encoding in {"utf-8", "utf8", "text"}:
            return data.encode("utf-8")
        if encoding == "hex":
            return bytes.fromhex(data)
        if encoding == "base64":
            return base64.b64decode(data, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    return None


def _encode_env_block(env_values: Dict[str, bytes], stdin_data: bytes = b"") -> bytes:
    parts = []
    for key, value in env_values.items():
        safe_key = str(key).replace("\x00", "")
        safe_value = bytes(value).split(b"\x00", 1)[0]
        parts.append(safe_key.encode("utf-8", errors="replace") + b"=" + safe_value + b"\x00")
    return b"".join(parts) + b"\x00" + stdin_data


def _encode_nul_fields(abi: Dict[str, Any], env_values: Dict[str, bytes], stdin_data: bytes = b"") -> bytes:
    fields_meta: List[Dict[str, Any]] = []
    for segment in abi.get("segments") or []:
        if isinstance(segment, dict) and segment.get("kind") == "nul_terminated_fields":
            fields_meta = [item for item in segment.get("fields") or [] if isinstance(item, dict)]
            break
    field_count = 0
    for segment in abi.get("segments") or []:
        if isinstance(segment, dict) and segment.get("kind") == "nul_terminated_fields":
            field_count = max(field_count, int(segment.get("field_count") or 0))
    for field in fields_meta:
        field_count = max(field_count, int(field.get("index") or 0) + 1)
    fields = [b""] * field_count
    key_to_index = {
        str(field.get("key") or ""): int(field.get("index") or 0)
        for field in fields_meta
        if str(field.get("key") or "")
    }
    for key, value in env_values.items():
        if key not in key_to_index:
            continue
        fields[key_to_index[key]] = bytes(value).split(b"\x00", 1)[0]
    return b"\x00".join(fields) + b"\x00" + stdin_data


def _parse_env_block_seed(data: bytes) -> Tuple[Dict[str, bytes], bytes, bool]:
    env: Dict[str, bytes] = {}
    offset = 0
    valid = False
    while offset <= len(data):
        nul = data.find(b"\x00", offset)
        if nul < 0:
            return env, data[offset:], valid
        if nul == offset:
            return env, data[offset + 1 :], True
        entry = data[offset:nul]
        if b"=" in entry:
            key, value = entry.split(b"=", 1)
            try:
                decoded_key = key.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                decoded_key = key.decode("utf-8", errors="replace")
            env[decoded_key] = value
        offset = nul + 1
    return env, b"", valid


def _parse_nul_fields_seed(data: bytes, abi: Dict[str, Any]) -> Tuple[Dict[str, bytes], bytes, bool]:
    fields_meta: List[Dict[str, Any]] = []
    field_count = 0
    for segment in abi.get("segments") or []:
        if isinstance(segment, dict) and segment.get("kind") == "nul_terminated_fields":
            fields_meta = [item for item in segment.get("fields") or [] if isinstance(item, dict)]
            field_count = int(segment.get("field_count") or 0)
            break
    for field in fields_meta:
        field_count = max(field_count, int(field.get("index") or 0) + 1)
    if field_count <= 0:
        return {}, data, False
    values: List[bytes] = []
    offset = 0
    for _ in range(field_count):
        nul = data.find(b"\x00", offset)
        if nul < 0:
            return {}, data[offset:], False
        values.append(data[offset:nul])
        offset = nul + 1
    env: Dict[str, bytes] = {}
    for field in fields_meta:
        idx = int(field.get("index") or 0)
        key = str(field.get("key") or "")
        if key and idx < len(values):
            env[key] = values[idx]
    return env, data[offset:], True


def _agent7_encode_seed_for_abi(
    suggestion: Dict[str, Any],
    abi: Dict[str, Any],
    path_guard_info: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[bytes], Dict[str, Any], Optional[str]]:
    layout = str(abi.get("layout_kind") or "stdin_only")
    if layout == "custom":
        return None, {"status": "invalid", "reason": "custom_layout_unencoded"}, "custom_layout_unencoded"
    logical_values = _suggestion_channel_values(suggestion)
    raw_data = _decode_agent7_seed(suggestion)
    env_values: Dict[str, bytes] = {}
    stdin_data = b""
    bindings_used: List[Dict[str, Any]] = []
    reframed = False

    for item in logical_values:
        channel = str(
            item.get("channel_id")
            or item.get("channel")
            or item.get("key")
            or item.get("path")
            or item.get("arg")
            or ""
        )
        value = _decode_channel_value(item)
        if not value:
            return None, {}, "invalid_or_empty_channel_value"
        binding = _find_abi_binding(abi, channel)
        if not binding:
            return None, {}, "missing_harness_binding"
        if _agent7_binding_is_state_only(binding):
            return None, {}, "state_only_channel"
        if len(value) > _agent7_binding_value_limit(binding, abi):
            return None, {}, "channel_value_too_large"
        segment = str(binding.get("segment") or binding.get("channel") or "")
        if segment in {"env_block", "env_fields"}:
            env_values[str(binding.get("key") or binding.get("source") or channel)] = value
        else:
            stdin_data = value
        bindings_used.append(binding)

    if not logical_values:
        if not raw_data:
            return None, {}, "invalid_or_empty_payload"
        channel = str(suggestion.get("input_channel") or "")
        binding = _find_abi_binding(abi, channel)
        if binding and _agent7_binding_is_state_only(binding):
            return None, {}, "state_only_channel"
        if binding and len(raw_data) > _agent7_binding_value_limit(binding, abi):
            return None, {}, "channel_value_too_large"
        if binding and str(binding.get("segment")) in {"env_block", "env_fields"}:
            env_values[str(binding.get("key") or binding.get("source") or channel)] = raw_data
            bindings_used.append(binding)
            reframed = True
        elif layout in {"env_block_then_stdin", "nul_fields_then_stdin"}:
            # Convert protocol-like raw packets when a known header maps to an env key.
            headers = _http_header_values(raw_data)
            for candidate in abi.get("bindings") or []:
                if (
                    not isinstance(candidate, dict)
                    or candidate.get("segment") not in {"env_block", "env_fields"}
                    or _agent7_binding_is_state_only(candidate)
                ):
                    continue
                for alias in candidate.get("aliases") or []:
                    value = headers.get(str(alias).strip().lower())
                    if value:
                        if len(value) > _agent7_binding_value_limit(candidate, abi):
                            return None, {}, "channel_value_too_large"
                        env_values[str(candidate.get("key") or candidate.get("source") or alias)] = value
                        bindings_used.append(candidate)
                        reframed = True
                        break
                if bindings_used:
                    break
            if not bindings_used:
                return None, {}, "misframed_unmapped_channel"
        elif binding:
            stdin_data = raw_data
            bindings_used.append(binding)
        elif layout in {"stdin_only", "raw_bytes", "socket_stream"}:
            stdin_data = raw_data
        else:
            return None, {}, "missing_harness_binding"

    path_guard_fixups: List[Dict[str, Any]] = []
    if layout in {"env_block_then_stdin", "nul_fields_then_stdin"}:
        path_guard_fixups = _agent7_apply_path_guard_defaults(
            abi,
            env_values,
            bindings_used,
            path_guard_info,
        )

    if layout == "env_block_then_stdin":
        if not env_values and bindings_used:
            return None, {}, "missing_env_binding_value"
        data = _encode_env_block(env_values, stdin_data)
    elif layout == "nul_fields_then_stdin":
        if not env_values and bindings_used:
            return None, {}, "missing_env_binding_value"
        data = _encode_nul_fields(abi, env_values, stdin_data)
    elif layout in {"stdin_only", "raw_bytes", "socket_stream"}:
        data = stdin_data or raw_data or b""
    else:
        return None, {}, "custom_layout_unencoded"

    preflight = _preflight_seed_against_abi(data, abi, bindings_used)
    if path_guard_fixups:
        preflight["path_guard_fixups"] = path_guard_fixups
        preflight["path_guard_satisfied"] = True
    if preflight.get("status") != "valid":
        return None, preflight, str(preflight.get("reason") or "preflight_failed")
    framing_status = "reframed" if reframed else "valid"
    metadata = {
        "harness_layout": layout,
        "bindings_used": [
            {
                "source": b.get("source"),
                "channel": b.get("channel"),
                "segment": b.get("segment"),
                "key": b.get("key"),
            }
            for b in bindings_used
            if isinstance(b, dict)
        ],
        "encoded_segments": sorted({str(b.get("segment") or "") for b in bindings_used if isinstance(b, dict) and b.get("segment")}),
        "framing_status": framing_status,
        "preflight_summary": preflight,
        "path_guard_fixups": path_guard_fixups,
    }
    return data, metadata, None


def _preflight_seed_against_abi(
    data: bytes,
    abi: Dict[str, Any],
    bindings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    layout = str(abi.get("layout_kind") or "")
    if layout == "env_block_then_stdin":
        env, stdin_data, terminated = _parse_env_block_seed(data)
        runtime_parser_compatible = bool((abi.get("parser_rules") or {}).get("runtime_parser_compatible", True))
        missing = [
            str(binding.get("key") or binding.get("source") or "")
            for binding in bindings
            if isinstance(binding, dict)
            and binding.get("segment") == "env_block"
            and str(binding.get("key") or binding.get("source") or "") not in env
        ]
        valid = terminated and runtime_parser_compatible and not missing
        if not terminated:
            reason = "unterminated_env_block"
        elif not runtime_parser_compatible:
            reason = "runtime_parser_incompatible"
        elif missing:
            reason = "missing_bound_env_key"
        else:
            reason = ""
        return {
            "status": "valid" if valid else "invalid",
            "reason": reason,
            "env_block_terminator_seen": bool(terminated),
            "runtime_parser_compatible": runtime_parser_compatible,
            "parsed_env_keys": sorted(env.keys()),
            "stdin_length": len(stdin_data),
            "missing_bindings": missing,
        }
    if layout == "nul_fields_then_stdin":
        env, stdin_data, terminated = _parse_nul_fields_seed(data, abi)
        missing = [
            str(binding.get("key") or binding.get("source") or "")
            for binding in bindings
            if isinstance(binding, dict)
            and binding.get("segment") == "env_fields"
            and str(binding.get("key") or binding.get("source") or "") not in env
        ]
        return {
            "status": "valid" if terminated and not missing else "invalid",
            "reason": "" if terminated and not missing else ("unterminated_nul_fields" if not terminated else "missing_bound_env_field"),
            "parsed_env_keys": sorted(env.keys()),
            "stdin_length": len(stdin_data),
            "missing_bindings": missing,
        }
    if layout in {"stdin_only", "raw_bytes", "socket_stream"}:
        return {"status": "valid", "payload_length": len(data)}
    return {"status": "invalid", "reason": "custom_layout_unencoded"}


def _agent7_abi_baseline_payloads(
    abi: Dict[str, Any],
    contract: Dict[str, Any],
    path_guard_info: Optional[Dict[str, Any]] = None,
) -> List[Tuple[str, bytes, Dict[str, Any]]]:
    sink = contract.get("sink") if isinstance(contract.get("sink"), dict) else {}
    classes = sink.get("vulnerability_classes") or []
    if not isinstance(classes, list):
        classes = []
    value = "FIRMFUZZ"
    if "command_injection" in {str(cls) for cls in classes}:
        value = "urn:schemas-upnp-org:service:WANIPConn:1;echo FIRMFUZZ"
    elif "format_string" in {str(cls) for cls in classes}:
        value = "%p.%p.%s.FIRMFUZZ"
    elif any(str(cls) in {"path_traversal", "arbitrary_file_access", "arbitrary_file_write"} for cls in classes):
        value = "../../../../etc/passwd"

    env_binding = None
    for binding in abi.get("bindings") or []:
        if not isinstance(binding, dict):
            continue
        if binding.get("segment") in {"env_block", "env_fields"}:
            if str(binding.get("key") or "").upper() in {"HTTP_ST", "HTTP_SOAPACTION", "QUERY_STRING"}:
                env_binding = binding
                break
            if env_binding is None:
                env_binding = binding
    if env_binding:
        channel = str(env_binding.get("key") or env_binding.get("source") or "")
        suggestion = {
            "kind": f"abi_{sanitize_filename(channel)}_probe",
            "channel_values": [{"channel": channel, "encoding": "utf-8", "value": value}],
            "input_channel": channel,
            "target_sink": sink.get("name", ""),
            "target_argument": 0,
            "poc_likelihood": "possible",
        }
        data, metadata, error = _agent7_encode_seed_for_abi(suggestion, abi, path_guard_info)
        if data and not error:
            return [(str(suggestion["kind"]), data, metadata)]
    layout = str(abi.get("layout_kind") or "")
    if layout in {"stdin_only", "raw_bytes", "socket_stream"}:
        data = value.encode("utf-8")
        return [("abi_stdin_probe", data, {"harness_layout": layout, "framing_status": "valid"})]
    return []


def _run_agent7_llm_seed_analysis(
    config: Dict[str, Any],
    input_data: Dict[str, Any],
    phase_dir: Path,
    timeout_seconds: int,
    verbose: bool,
) -> Tuple[List[Dict[str, Any]], str, str]:
    """Ask the optional LLM for evidence-backed, candidate-only seed payloads."""
    pipeline_defaults = load_pipeline_config().get("defaults", {})
    if not _config_bool(
        "PIPELINE",
        "SEED_LLM_ANALYSIS",
        bool(pipeline_defaults.get("seed_llm_analysis", True)),
    ):
        return [], "disabled", ""
    contract = _agent7_selected_contract(input_data)
    if not contract:
        return [], "skipped", "No selected semantic contract was available."
    llm_cfg = config.get("llm", {})
    if not llm_cfg.get("ai_augmentation", {}).get("enabled", True):
        return [], "disabled", "Agent7 AI augmentation is disabled."
    llm_input = _agent7_llm_input(input_data)
    llm_dir = phase_dir / "agent7_seed_generator_llm"
    llm_dir.mkdir(parents=True, exist_ok=True)
    task = (
        "Propose only candidate PoC-like logical fuzz seed values for this existing contract. "
        "Use vulnerability_target, controllable_inputs, path_semantics, state_preconditions, "
        "positive_evidence, and any targeted evidence_windows as the only evidence. Do not invent "
        "paths, sinks, or channels; do not claim a confirmed vulnerability; do not execute commands "
        "or side effects. Use channel_values keyed by controllable_inputs[].channel_id. Filesystem "
        "fixtures and other state_preconditions are not fuzz seed channels. If path_semantics contains "
        "inferred_path_guards, every likely PoC must satisfy one listed guard while preserving the "
        "dangerous payload in a source-to-sink argument. Do not frame final binary seeds; the runner "
        "will encode env blocks, stdin, argv, or socket bytes deterministically."
    )
    llm_config = copy.deepcopy(config)
    llm_config["name"] = "Agent7 PoC Seed Analyst"
    llm_config["output_schema"] = {
        "type": "object",
        "required": ["seed_suggestions"],
        "properties": {
            "seed_suggestions": {
                "type": "array",
                "items": {"type": "object"},
            }
        },
    }
    llm_timeout_default = int(
        pipeline_defaults.get(
            "agent7_llm_timeout",
            llm_cfg.get("ai_augmentation", {}).get("timeout_seconds", timeout_seconds),
        )
    )
    llm_timeout = min(
        max(1, timeout_seconds),
        max(1, _config_int("PIPELINE", "AGENT7_LLM_TIMEOUT", llm_timeout_default)),
    )
    success, output, raw = call_claude_agent(
        agent_config=llm_config,
        task_prompt=task,
        input_data=llm_input,
        phase_dir=llm_dir,
        timeout_seconds=llm_timeout,
        verbose=verbose,
    )
    if not success:
        status = "timeout" if output.get("error_type") == "timeout" else "failed"
        return [], status, str(output.get("error") or "LLM seed analysis failed")
    suggestions = output.get("seed_suggestions") if isinstance(output, dict) else []
    if not isinstance(suggestions, list):
        return [], "failed", "LLM output did not contain seed_suggestions[]"
    return [s for s in suggestions if isinstance(s, dict)], "success", ""


def run_agent7_seed_generator(
    config: Dict[str, Any],
    input_data: Dict[str, Any],
    phase_dir: Path,
    timeout_seconds: int,
    verbose: bool = False,
) -> Tuple[bool, Dict[str, Any], str]:
    started_at = time.monotonic()
    output_dir = Path(str(input_data.get("output_dir") or ".")).expanduser().resolve()
    seed_dir = output_dir / "seeds"
    seed_dir.mkdir(parents=True, exist_ok=True)
    cleaned_seed_artifacts: List[str] = []
    for stale in sorted(seed_dir.glob("seed_*.bin")) + [seed_dir / "seed_manifest.json"]:
        if not stale.exists() or not stale.is_file():
            continue
        try:
            stale.unlink()
            cleaned_seed_artifacts.append(stale.name)
        except OSError:
            # Non-fatal: writing the new file will fail loudly if the stale
            # artifact blocks a required output path.
            pass
    contract = _agent7_selected_contract(input_data)
    sink = contract.get("sink") if isinstance(contract.get("sink"), dict) else {}
    likelihood = contract.get("vulnerability_likelihood") if isinstance(contract.get("vulnerability_likelihood"), dict) else {}
    contract_id = str(contract.get("contract_id") or "")
    harness_seed_abi = _agent7_harness_seed_abi(input_data)
    state_model: Dict[str, Any] = {}
    vulnerability_model: Dict[str, Any] = {}
    classes = sink.get("vulnerability_classes") or []
    if not isinstance(classes, list):
        classes = []
    effective_sink = str(sink.get("name") or "")
    pipeline_defaults = load_pipeline_config().get("defaults", {})
    total_budget_seconds = max(
        30,
        _config_int(
            "PIPELINE",
            "AGENT7_TOTAL_BUDGET_SECONDS",
            int(pipeline_defaults.get("agent7_total_budget_seconds", 600)),
        ),
    )
    finalize_reserve_seconds = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT7_FINALIZE_RESERVE_SECONDS",
            int(pipeline_defaults.get("agent7_finalize_reserve_seconds", 10)),
        ),
    )
    min_llm_budget_seconds = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT7_MIN_LLM_BUDGET_SECONDS",
            int(pipeline_defaults.get("agent7_min_llm_budget_seconds", 20)),
        ),
    )
    configured_llm_timeout = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT7_LLM_TIMEOUT",
            int(pipeline_defaults.get("agent7_llm_timeout", 590)),
        ),
    )
    llm_budget_seconds = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT7_LLM_BUDGET_SECONDS",
            int(pipeline_defaults.get("agent7_llm_budget_seconds", 600)),
        ),
    )
    llm_timeout_seconds = min(configured_llm_timeout, llm_budget_seconds)
    llm_parallelized = True
    llm_executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
    llm_future: Optional[concurrent.futures.Future] = None
    if llm_timeout_seconds < min_llm_budget_seconds:
        llm_suggestions, llm_status, llm_error = [], "skipped_insufficient_budget", (
            f"Configured Agent7 LLM timeout is {llm_timeout_seconds}s; "
            f"minimum LLM budget is {min_llm_budget_seconds}s."
        )
    else:
        llm_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        llm_future = llm_executor.submit(
            _run_agent7_llm_seed_analysis,
            config,
            input_data,
            phase_dir,
            llm_timeout_seconds,
            verbose,
        )
        llm_suggestions, llm_status, llm_error = [], "pending", ""
    state_model = resolve_firmware_state_model(input_data, input_data)
    vulnerability_model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    model_classes = vulnerability_model.get("classes") if isinstance(vulnerability_model.get("classes"), list) else []
    if model_classes:
        classes = model_classes
    effective_sink = str(vulnerability_model.get("effective_sink") or effective_sink)
    payloads = [
        ("empty", b""),
        ("ascii_short", b"A" * 16),
        ("ascii_long", b"A" * 256),
        ("format_string", b"%p%p%p%p"),
        ("null_bytes", b"\x00" * 8),
        ("incremental", bytes(range(64))),
        ("http_post", b"POST /HNAP1/ HTTP/1.1\r\nContent-Length: 32\r\n\r\n" + b"A" * 32),
        ("shell_words", b"id whoami uname cat etc passwd"),
    ]
    if state_model:
        for tag in vulnerability_model.get("seed_tags", []) if isinstance(vulnerability_model.get("seed_tags"), list) else []:
            tag = str(tag)
            if tag == "shell_metacharacters":
                payloads.append(("vuln_shell_metacharacters", b";id&&whoami|uname -a`id`$(id)"))
            elif tag == "command_separators":
                payloads.append(("vuln_command_separators", b"a;b&&c||d|e"))
            elif tag == "format_strings":
                payloads.append(("vuln_format_strings", b"%p.%p.%s.%n"))
            elif tag == "path_traversal":
                payloads.append(("vuln_path_traversal", b"../../../../etc/passwd\x00/var/etc/hnapasswd"))
            elif tag == "sensitive_paths":
                payloads.append(("vuln_sensitive_paths", b"/etc/passwd\n/proc/self/environ\n/var/etc/hnapasswd"))
            elif tag == "config_keys":
                payloads.append(("vuln_config_keys", b"admin_password=firmfuzz\nremote_management=1"))
            elif tag == "urls":
                payloads.append(("vuln_urls", b"http://127.0.0.1:80/\nhttp://169.254.169.254/latest/meta-data/"))
            elif tag == "internal_ips":
                payloads.append(("vuln_internal_ips", b"127.0.0.1\n192.168.0.1\n10.0.0.1"))
            elif tag == "large_sizes":
                payloads.append(("vuln_large_sizes", b"4294967295\n2147483648\n65535"))
            elif tag == "integer_boundaries":
                payloads.append(("vuln_integer_boundaries", b"\xff\xff\xff\x7f\x00\x00\x00\x80\xff\xff\xff\xff"))
            elif tag == "secret_markers":
                payloads.append(("vuln_secret_markers", b"password token secret private_key"))
        env_names = [
            str(v.get("name"))
            for v in state_model.get("environment_variables", [])
            if isinstance(v, dict) and v.get("name")
        ]
        if env_names:
            payloads.append(
                (
                    "state_env_json",
                    json.dumps(
                        {
                            "env": {name: "FUZZ" for name in env_names[:8]},
                            "body": "A=1&B=2;id",
                        },
                        sort_keys=True,
                    ).encode("utf-8"),
                )
            )
        if state_model.get("sink_observation"):
            payloads.append(("state_sink_command_words", b"cmd echo FIRMFUZZ id uname -a"))
    baseline_metadata: Dict[str, Dict[str, Any]] = {}
    path_guard_info = _agent7_infer_path_guard_defaults(input_data)
    for kind, data, metadata in _agent7_abi_baseline_payloads(harness_seed_abi, contract, path_guard_info):
        payloads.append((kind, data))
        baseline_metadata[kind] = metadata
    baseline_seed_count = len(payloads)
    agent7_remaining_budget_seconds = max(
        0,
        int(total_budget_seconds - (time.monotonic() - started_at) - finalize_reserve_seconds),
    )
    if llm_future is not None:
        try:
            llm_suggestions, llm_status, llm_error = llm_future.result()
        finally:
            if llm_executor is not None:
                llm_executor.shutdown(wait=False)
    max_poc_seeds = max(
        0,
        _config_int(
            "PIPELINE",
            "AGENT7_MAX_POC_SEEDS",
            int(pipeline_defaults.get("agent7_max_poc_seeds", 8)),
        ),
    )
    max_payload_bytes = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT7_MAX_POC_PAYLOAD_BYTES",
            int(pipeline_defaults.get("agent7_max_poc_payload_bytes", 4096)),
        ),
    )
    poc_payloads = []
    rejected_suggestions = []
    seen_poc = set()
    for suggestion in llm_suggestions:
        likelihood_label = str(suggestion.get("poc_likelihood") or "possible").lower()
        if likelihood_label not in {"possible", "likely"}:
            rejected_suggestions.append({"reason": "poc_likelihood_not_eligible", "suggestion": suggestion})
            continue
        data, seed_metadata, encode_error = _agent7_encode_seed_for_abi(
            suggestion,
            harness_seed_abi,
            path_guard_info,
        )
        if encode_error or not data:
            rejected_suggestions.append({
                "reason": encode_error or "invalid_or_empty_payload",
                "suggestion": suggestion,
                "harness_layout": harness_seed_abi.get("layout_kind"),
                "preflight_summary": seed_metadata if isinstance(seed_metadata, dict) else {},
            })
            continue
        if len(data) > max_payload_bytes:
            rejected_suggestions.append({"reason": "payload_too_large", "suggestion": suggestion})
            continue
        channel = str(suggestion.get("input_channel") or "")
        target_sink = str(effective_sink or suggestion.get("target_sink") or sink.get("name") or "")
        key = hashlib.sha1(data + b"\x00" + channel.encode() + b"\x00" + target_sink.encode()).hexdigest()
        if key in seen_poc:
            continue
        seen_poc.add(key)
        poc_payloads.append((suggestion, data, key, seed_metadata))
        if len(poc_payloads) >= max_poc_seeds:
            break

    seed_files = []
    seed_records = []
    for idx, (kind, data) in enumerate(payloads):
        path = seed_dir / f"seed_{idx:02d}_{sanitize_filename(kind)}.bin"
        path.write_bytes(data)
        seed_files.append(str(path))
        record = {
            "seed_id": f"seed_{idx:03d}",
            "file": path.name,
            "kind": "baseline",
            "contract_id": contract_id,
            "sha1": hashlib.sha1(data).hexdigest(),
        }
        if kind in baseline_metadata:
            record.update({
                "validation_status": "abi_preflight_baseline",
                "harness_layout": baseline_metadata[kind].get("harness_layout", ""),
                "bindings_used": baseline_metadata[kind].get("bindings_used", []),
                "encoded_segments": baseline_metadata[kind].get("encoded_segments", []),
                "framing_status": baseline_metadata[kind].get("framing_status", ""),
                "preflight_summary": baseline_metadata[kind].get("preflight_summary", {}),
                "path_guard_fixups": baseline_metadata[kind].get("path_guard_fixups", []),
            })
        seed_records.append(record)
    for offset, (suggestion, data, digest, seed_metadata) in enumerate(poc_payloads, start=len(payloads)):
        kind = sanitize_filename(str(suggestion.get("kind") or "poc_likely"))
        path = seed_dir / f"seed_{offset:02d}_llm_poc_{kind}.bin"
        path.write_bytes(data)
        seed_files.append(str(path))
        seed_records.append({
            "seed_id": f"seed_{offset:03d}",
            "file": path.name,
            "kind": "llm_poc_likely",
            "contract_id": contract_id,
            "vulnerability_class": classes[0] if classes else "",
            "input_channel": suggestion.get("input_channel", ""),
            "target_sink": effective_sink or suggestion.get("target_sink", sink.get("name", "")),
            "target_argument": "command" if "command_injection" in classes else suggestion.get("target_argument"),
            "secondary_hypothesis": bool(
                suggestion.get("target_sink")
                and effective_sink
                and str(suggestion.get("target_sink")) != effective_sink
            ),
            "poc_likelihood": str(suggestion.get("poc_likelihood") or "possible"),
            "evidence": [str(e) for e in suggestion.get("evidence") or likelihood.get("positive_evidence") or [] if str(e).strip()],
            "rationale": str(suggestion.get("rationale") or ""),
            "sha1": hashlib.sha1(data).hexdigest(),
            "validation_status": "candidate_only",
            "safety": str(suggestion.get("safety") or "intercepted_sink_only"),
            "dedup_key": digest,
            "harness_layout": seed_metadata.get("harness_layout", ""),
            "bindings_used": seed_metadata.get("bindings_used", []),
            "encoded_segments": seed_metadata.get("encoded_segments", []),
            "framing_status": seed_metadata.get("framing_status", ""),
            "preflight_summary": seed_metadata.get("preflight_summary", {}),
            "path_guard_fixups": seed_metadata.get("path_guard_fixups", []),
        })
    manifest = {
        "seed_records": seed_records,
        "contract_id": contract_id,
        "firmware_state_model_ref": str(input_data.get("firmware_state_model_path") or ""),
        "harness_seed_abi": harness_seed_abi,
        "path_guard_seed_constraints": path_guard_info,
        "baseline_seed_count": baseline_seed_count,
        "poc_seed_count": len(poc_payloads),
        "ai_seed_count": len(poc_payloads),
        "llm_analysis_status": llm_status,
        "llm_analysis_error": llm_error,
        "llm_timeout_seconds": llm_timeout_seconds,
        "agent7_total_budget_seconds": total_budget_seconds,
        "agent7_llm_budget_seconds": llm_budget_seconds,
        "agent7_remaining_budget_seconds": agent7_remaining_budget_seconds,
        "agent7_llm_parallelized": llm_parallelized,
        "degraded": llm_status in {"timeout", "failed", "skipped_insufficient_budget"},
        "fallback_used": "deterministic_baseline" if llm_status in {"timeout", "failed", "skipped_insufficient_budget"} else "",
        "rejected_suggestions": rejected_suggestions,
        "cleaned_seed_artifacts": cleaned_seed_artifacts,
        "cleaned_seed_artifact_count": len(cleaned_seed_artifacts),
        "generated_at": datetime.now().isoformat(),
    }
    manifest_path = seed_dir / "seed_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    output = {
        "status": "success",
        "seed_dir": str(seed_dir),
        "seed_files": seed_files,
        "seed_manifest": str(manifest_path),
        "contract_id": contract_id,
        "ai_seed_count": len(poc_payloads),
        "baseline_seed_count": baseline_seed_count,
        "poc_seed_count": len(poc_payloads),
        "llm_analysis_status": llm_status,
        "llm_analysis_error": llm_error,
        "llm_timeout_seconds": llm_timeout_seconds,
        "agent7_total_budget_seconds": total_budget_seconds,
        "agent7_llm_budget_seconds": llm_budget_seconds,
        "agent7_remaining_budget_seconds": agent7_remaining_budget_seconds,
        "agent7_llm_parallelized": llm_parallelized,
        "degraded": llm_status in {"timeout", "failed", "skipped_insufficient_budget"},
        "fallback_used": "deterministic_baseline" if llm_status in {"timeout", "failed", "skipped_insufficient_budget"} else "",
        "harness_seed_abi": harness_seed_abi,
        "path_guard_seed_constraints": path_guard_info,
        "cleaned_seed_artifacts": cleaned_seed_artifacts,
        "cleaned_seed_artifact_count": len(cleaned_seed_artifacts),
    }
    return True, output, json.dumps(output, indent=2)


def _summarize_sink_observations(path: Path) -> Dict[str, Any]:
    """Stream, deduplicate, and bound runtime observations kept in pipeline state."""
    max_samples = max(1, _config_int("PIPELINE", "AGENT8_MAX_OBSERVATION_SAMPLES", 64))
    max_tracked_unique = max(1, _config_int("PIPELINE", "AGENT8_MAX_TRACKED_UNIQUE_OBSERVATIONS", 100000))
    summary: Dict[str, Any] = {
        "report": str(path) if path.exists() else "",
        "total_count": 0,
        "unique_count": 0,
        "duplicate_count": 0,
        "sample_count": 0,
        "samples": [],
        "observed_keys": [],
        "artifact_reasons": [],
        "unique_tracking_truncated": False,
    }
    if not path.exists() or not path.is_file() or path.stat().st_size == 0:
        return summary

    observed_keys = set()
    artifact_reasons = set()
    seen = set()

    def add(observation: Dict[str, Any]) -> None:
        summary["total_count"] += 1
        for key, value in observation.items():
            if value not in (None, "", False, []):
                observed_keys.add(str(key))
        nested = observation.get("observations")
        if isinstance(nested, list):
            observed_keys.update(str(key) for key in nested if str(key).strip())
        if observation.get("host_side_artifact") is True or observation.get("harness_artifact") is True:
            artifact_reasons.add(
                str(
                    observation.get("artifact_rejection_reason")
                    or observation.get("artifact_reason")
                    or "host-side harness artifact"
                )
            )
        digest = hashlib.sha1(
            json.dumps(observation, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if digest in seen:
            summary["duplicate_count"] += 1
            return
        if len(seen) >= max_tracked_unique:
            summary["unique_tracking_truncated"] = True
            return
        seen.add(digest)
        summary["unique_count"] += 1
        if len(summary["samples"]) < max_samples:
            summary["samples"].append(observation)

    parsed_whole = False
    if path.stat().st_size <= 8 * 1024 * 1024:
        try:
            parsed = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            parsed_whole = True
            if isinstance(parsed, list):
                for observation in parsed:
                    if isinstance(observation, dict):
                        add(observation)
            elif isinstance(parsed, dict):
                nested = parsed.get("observations")
                if isinstance(nested, list):
                    for observation in nested:
                        if isinstance(observation, dict):
                            add(observation)
                else:
                    add(parsed)
        except (OSError, json.JSONDecodeError):
            parsed_whole = False
    if not parsed_whole:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip().rstrip(",")
                if not line or line in {"[", "]"}:
                    continue
                try:
                    observation = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(observation, dict):
                    add(observation)

    summary["sample_count"] = len(summary["samples"])
    summary["observed_keys"] = sorted(observed_keys)
    summary["artifact_reasons"] = sorted(artifact_reasons)
    return summary


def _read_sink_observations(path: Path) -> List[Dict[str, Any]]:
    """Compatibility wrapper returning only bounded, unique observation samples."""
    return _summarize_sink_observations(path)["samples"]


def _trusted_runtime_observation(observation: Dict[str, Any]) -> bool:
    if observation.get("observation_source") == "runtime_hook":
        return True
    if observation.get("vulnerability_signal") is True or observation.get("vulnerability_confirmed") is True:
        return True
    if observation.get("input_digest") not in (None, "", []) or observation.get("observation_hash") not in (None, "", []):
        return True
    if observation.get("testcase_sha1") not in (None, "", []):
        return True
    if observation.get("runtime_observed") is True:
        return True
    return False


def _observation_has_argument_evidence(observation: Dict[str, Any]) -> bool:
    for key in (
        "argument_sample",
        "execution_sink_argument",
        "path_sample",
        "resolved_filesystem_path",
        "destination_sample",
        "network_destination",
        "format_sample",
        "format_argument",
        "output_sample",
    ):
        if observation.get(key) not in (None, "", []):
            return True
    return False


def _build_vulnerability_evidence(
    state_model: Dict[str, Any],
    observations: List[Dict[str, Any]],
    crash_files: List[str],
    run_status: str,
    observation_summary: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    required = [str(r) for r in model.get("required_observations") or [] if str(r).strip()]
    classes = [str(c) for c in model.get("classes") or [] if str(c).strip()]
    observed_keys = set()
    trusted_observations = [observation for observation in observations if _trusted_runtime_observation(observation)]
    for observation in trusted_observations:
        for key, value in observation.items():
            if value not in (None, "", False, []):
                observed_keys.add(str(key))
        for key in observation.get("observations", []) if isinstance(observation.get("observations"), list) else []:
            observed_keys.add(str(key))
        if observation.get("argument_sample") not in (None, "", []):
            observed_keys.add("execution_sink_argument")
            observed_keys.add("config_key_value")
        if observation.get("execution_sink_argument") not in (None, "", []):
            observed_keys.add("execution_sink_argument")
        if observation.get("path_sample") not in (None, "", []):
            observed_keys.add("resolved_filesystem_path")
            observed_keys.add("filesystem_observation")
        if observation.get("resolved_filesystem_path") not in (None, "", []):
            observed_keys.add("resolved_filesystem_path")
            observed_keys.add("filesystem_observation")
        if observation.get("destination_sample") not in (None, "", []):
            observed_keys.add("network_destination")
        if observation.get("network_destination") not in (None, "", []):
            observed_keys.add("network_destination")
        if observation.get("format_sample") not in (None, "", []):
            observed_keys.add("format_argument")
        if observation.get("format_argument") not in (None, "", []):
            observed_keys.add("format_argument")
        if observation.get("contains_fuzz_bytes") is True or observation.get("input_influence_status"):
            observed_keys.add("fuzz_byte_argument_influence")
            observed_keys.add("destination_input_influence")
    missing = [r for r in required if r not in observed_keys]
    artifact_reasons = list((observation_summary or {}).get("artifact_reasons") or [])
    artifact_reasons.extend(
        str(observation.get("artifact_rejection_reason") or observation.get("artifact_reason") or "host-side harness artifact")
        for observation in observations
        if observation.get("host_side_artifact") is True or observation.get("harness_artifact") is True
    )
    artifact_reasons = list(dict.fromkeys(artifact_reasons))
    if not model:
        status = "not_applicable"
        artifact_reason = ""
    elif artifact_reasons:
        status = "rejected"
        artifact_reason = "; ".join(artifact_reasons)
    elif trusted_observations and any(o.get("vulnerability_confirmed") is True for o in trusted_observations):
        status = "confirmed"
        artifact_reason = ""
    elif trusted_observations and not missing:
        status = "candidate"
        artifact_reason = ""
    elif crash_files and run_status == "crash_found" and not set(classes).intersection({
        "command_injection",
        "path_traversal",
        "arbitrary_file_access",
        "arbitrary_file_write",
        "config_tampering",
        "ssrf_network_side_effect",
        "format_string",
    }):
        status = "candidate"
        artifact_reason = ""
    elif crash_files and run_status == "crash_found":
        status = "rejected"
        artifact_reason = "candidate_crash_without_sink_evidence"
    else:
        status = "rejected"
        artifact_reason = "missing required runtime observations"
    return {
        "contract_id": state_model.get("contract_id", ""),
        "primary_class": model.get("primary_class", ""),
        "classes": classes,
        "evidence_status": status,
        "observations": trusted_observations,
        "ignored_observation_count": max(0, len(observations) - len(trusted_observations)),
        "observation_summary": {
            key: value
            for key, value in (observation_summary or {}).items()
            if key not in {"samples", "observed_keys", "artifact_reasons"}
        },
        "missing_requirements": missing,
        "artifact_rejection_reason": artifact_reason,
    }


def _extract_vulnerability_signal(
    combined: str,
    observations: List[Dict[str, Any]],
    artifact_groups: Dict[str, List[str]],
) -> Dict[str, Any]:
    def parse_digest(value: Any) -> Optional[int]:
        text = str(value or "").strip().lower()
        if not text:
            return None
        try:
            return int(text, 16)
        except ValueError:
            return None

    confirmed_digests = {
        parsed
        for parsed in (
            parse_digest(observation.get("input_digest"))
            for observation in observations
            if observation.get("vulnerability_signal") is True
            or observation.get("vulnerability_confirmed") is True
        )
        if parsed is not None
    }
    trigger_artifacts: List[str] = []
    seen_trigger_artifacts: set = set()

    def add_trigger_artifact(raw_path: Any) -> None:
        path_text = str(raw_path or "").strip().strip("'\"")
        if not path_text or path_text in seen_trigger_artifacts:
            return
        seen_trigger_artifacts.add(path_text)
        trigger_artifacts.append(path_text)

    for raw_path in artifact_groups.get("crash") or []:
        path = Path(str(raw_path)).expanduser()
        if not path.exists() or not path.is_file() or not confirmed_digests:
            continue
        try:
            digest = _firmfuzz_input_digest(path.read_bytes())
        except OSError:
            continue
        if digest in confirmed_digests:
            add_trigger_artifact(str(path))

    marker_spans = list(
        re.finditer(
            r"FIRMFUZZ_VULN_SIGNAL\s+class=([^\s]+)\s+sink=([^\s]+)\s+reason=([^\s]+)",
            combined or "",
        )
    )
    for marker_item in marker_spans:
        tail = (combined or "")[marker_item.end(): marker_item.end() + 8000]
        artifact_match = re.search(r"Test unit written to\s+(\S+)", tail)
        if artifact_match:
            add_trigger_artifact(artifact_match.group(1))

    signal = {
        "detected": "FIRMFUZZ_VULN_SIGNAL" in (combined or ""),
        "class": "",
        "sink": "",
        "reason": "",
        "trigger_artifacts": trigger_artifacts,
    }
    marker = marker_spans[0] if marker_spans else None
    if marker:
        signal.update({"class": marker.group(1), "sink": marker.group(2), "reason": marker.group(3)})
    for observation in observations:
        if observation.get("vulnerability_signal") is True or observation.get("vulnerability_confirmed") is True:
            signal["detected"] = True
            signal["class"] = signal["class"] or str(observation.get("vulnerability_class") or "")
            signal["sink"] = signal["sink"] or str(observation.get("sink") or "")
            signal["reason"] = signal["reason"] or str(observation.get("signal_reason") or "confirmed_non_memory_vulnerability")
            break
    if (
        signal["detected"]
        and marker_spans
        and not signal["trigger_artifacts"]
        and not confirmed_digests
        and len(artifact_groups.get("crash") or []) == 1
    ):
        signal["trigger_artifacts"] = list(artifact_groups.get("crash") or [])
    return signal


def parse_libfuzzer_done_seconds(output: str) -> Optional[int]:
    """Extract libFuzzer's self-reported runtime from its final DONE line."""
    matches = re.findall(r"Done\s+\d+\s+runs\s+in\s+(\d+)\s+second\(s\)", output or "")
    if not matches:
        return None
    return int(matches[-1])


def _subprocess_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="backslashreplace")
    return str(value)


def _firmfuzz_input_digest(data: bytes) -> int:
    h = 1469598103934665603
    for byte in data:
        h ^= int(byte)
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def _clean_managed_fuzzer_artifacts(crash_dir: Path) -> List[str]:
    cleaned: List[str] = []
    for path in sorted(crash_dir.glob("*")):
        name = path.name
        if not name.startswith(("crash-", "oom-", "timeout-", "slow-unit-")):
            continue
        if not path.is_file():
            continue
        try:
            path.unlink()
            cleaned.append(name)
        except OSError:
            continue
    return cleaned


def _build_agent8_priority_seed_corpus(
    seed_dir: Path,
    output_dir: Path,
    state_model: Dict[str, Any],
) -> Tuple[Path, Dict[str, Any]]:
    """Prefer ABI-valid PoC seeds for non-memory campaigns.

    A small crash-only baseline seed can terminate libFuzzer before larger
    command-injection/path/SSRF PoC seeds are executed.  For non-memory
    campaigns, run the LLM PoC corpus first so hook signals are not masked by
    unrelated sanitizer artifacts.
    """
    report: Dict[str, Any] = {
        "enabled": False,
        "reason": "",
        "original_seed_dir": str(seed_dir),
        "priority_seed_dir": "",
        "selected_seed_count": 0,
        "selected_seed_files": [],
    }
    model = state_model.get("vulnerability_model") if isinstance(state_model.get("vulnerability_model"), dict) else {}
    classes = {str(item) for item in model.get("classes") or [] if str(item).strip()}
    primary = str(model.get("primary_class") or "").strip()
    if primary:
        classes.add(primary)
    non_memory_classes = set(HARD_HOOK_CLASSES) | {"format_string"}
    if not classes.intersection(non_memory_classes):
        report["reason"] = "not_non_memory_campaign"
        return seed_dir, report

    manifest_path = seed_dir / "seed_manifest.json"
    if not manifest_path.exists():
        report["reason"] = "missing_seed_manifest"
        return seed_dir, report
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        report["reason"] = "invalid_seed_manifest"
        return seed_dir, report
    records = manifest.get("seed_records") if isinstance(manifest, dict) else []
    if not isinstance(records, list):
        report["reason"] = "missing_seed_records"
        return seed_dir, report

    selected: List[Tuple[Dict[str, Any], Path]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        kind = str(record.get("kind") or "")
        if not kind.startswith("llm_poc"):
            continue
        if str(record.get("framing_status") or "") not in {"valid", "reframed"}:
            continue
        source = seed_dir / str(record.get("file") or "")
        if source.exists() and source.is_file():
            selected.append((record, source))
    if not selected:
        report["reason"] = "no_valid_poc_seed_records"
        return seed_dir, report

    priority_dir = output_dir / "agent8_priority_seeds"
    priority_dir.mkdir(parents=True, exist_ok=True)
    for stale in priority_dir.glob("*"):
        if stale.is_file():
            try:
                stale.unlink()
            except OSError:
                pass

    copied_records: List[Dict[str, Any]] = []
    copied_files: List[str] = []
    for record, source in selected:
        dest = priority_dir / source.name
        shutil.copy2(source, dest)
        copied_files.append(dest.name)
        copied = copy.deepcopy(record)
        copied["file"] = dest.name
        copied_records.append(copied)
    priority_manifest = {
        "seed_records": copied_records,
        "source_manifest": str(manifest_path),
        "priority_reason": "non_memory_poc_prepass",
        "generated_at": datetime.now().isoformat(),
    }
    (priority_dir / "seed_manifest.json").write_text(
        json.dumps(priority_manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    report.update({
        "enabled": True,
        "reason": "non_memory_poc_prepass",
        "priority_seed_dir": str(priority_dir),
        "selected_seed_count": len(copied_files),
        "selected_seed_files": copied_files,
    })
    return priority_dir, report


def _classify_fuzzer_artifacts(crash_dir: Path) -> Dict[str, List[str]]:
    artifacts = {"crash": [], "oom": [], "timeout": [], "unknown": []}
    for path in sorted(crash_dir.glob("*")):
        name = path.name
        if name.startswith("crash-"):
            artifacts["crash"].append(str(path))
        elif name.startswith("oom-"):
            artifacts["oom"].append(str(path))
        elif name.startswith(("timeout-", "slow-unit-")):
            artifacts["timeout"].append(str(path))
        else:
            artifacts["unknown"].append(str(path))
    return artifacts


def _agent8_failure_classification(
    returncode: Optional[int], combined: str, artifacts: Dict[str, List[str]], timed_out: bool
) -> Tuple[str, str, str, str]:
    """Return failure kind, subtype, run status, and actionable error text."""
    if timed_out:
        return "process_timeout", "runner_timeout", "timeout", "Fuzzer process exceeded the runner timeout."
    lowered = combined.lower()
    oom_markers = ("summary: libfuzzer: out-of-memory", "error: libfuzzer: out-of-memory", "out-of-memory")
    is_oom = bool(artifacts["oom"]) or any(marker in lowered for marker in oom_markers)
    if is_oom:
        harness_markers = ("setenv", "unsetenv", "putenv", "tsearch", "firmfuzz_setup_env", "firmfuzz_env_")
        if any(marker in lowered for marker in harness_markers):
            return (
                "harness_resource_artifact",
                "environment_mutation_oom",
                "harness_artifact",
                "Harness OOM is consistent with persistent environment mutation; regenerate with the fixed-buffer environment shim.",
            )
        return "libfuzzer_oom", "target_or_unknown_oom", "oom_found", "libFuzzer reported out-of-memory."
    if artifacts["crash"] or returncode == 77:
        parser_markers = ("parse_env_block", "llvmfuzzertestoneinput", "strlen")
        if all(marker in lowered for marker in parser_markers):
            return (
                "harness_artifact",
                "unbounded_fuzz_input_parser",
                "harness_artifact",
                "Harness env parser crashed while reading fuzz-controlled bytes; regenerate with bounded memchr parsing.",
            )
        reconstruction_markers = ("sobj_del", "firmware_deps", "stub", "cleanup")
        sanitizer_markers = ("addresssanitizer", "summary:")
        if (
            "llvmfuzzertestoneinput" in lowered
            and any(marker in lowered for marker in reconstruction_markers)
            and any(marker in lowered for marker in sanitizer_markers)
        ):
            return (
                "reconstruction_artifact_suspected",
                "generated_cleanup_or_stub_lifecycle",
                "harness_artifact",
                "Crash is consistent with reconstructed cleanup/stub lifecycle code before sink evidence; inspect Agent4 fidelity.",
            )
    if artifacts["crash"] or returncode == 77:
        asan_markers = (
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "global-buffer-overflow",
            "use-after-free",
            "double-free",
            "addresssanitizer",
        )
        if any(marker in lowered for marker in asan_markers):
            for marker in asan_markers:
                if marker in lowered:
                    subtype = "asan_" + marker
                    break
            else:
                subtype = "asan_detected"
            return (
                "memory_corruption_crash",
                subtype,
                "crash_found",
                "ASAN detected memory corruption; fuzz input preserved for triage.",
            )
        return "libfuzzer_crash", "sanitizer_or_signal", "crash_found", "libFuzzer reported a crash artifact."
    if artifacts["timeout"]:
        return "libfuzzer_timeout", "timeout_artifact", "timeout", "libFuzzer reported a timeout artifact."
    if returncode == 0:
        return "none", "", "completed", ""
    return "process_error", "nonzero_exit", "failed", f"Fuzzer exited with return code {returncode}."


def _agent8_diagnostic_details(
    failure_kind: str, combined: str, artifacts: Dict[str, List[str]]
) -> Tuple[str, List[str]]:
    lowered = combined.lower()
    evidence: List[str] = []
    if artifacts["oom"]:
        evidence.append("oom artifact present")
    if "out-of-memory" in lowered:
        evidence.append("libFuzzer out-of-memory summary")
    for marker in ("setenv", "unsetenv", "putenv", "tsearch", "firmfuzz_setup_env", "firmfuzz_env_"):
        if marker in lowered:
            evidence.append(f"stack/output contains {marker}")
    for marker in ("parse_env_block", "llvmfuzzertestoneinput", "strlen"):
        if marker in lowered:
            evidence.append(f"stack/output contains {marker}")
    for marker in ("sobj_del", "firmware_deps", "stub", "cleanup"):
        if marker in lowered:
            evidence.append(f"stack/output contains {marker}")
    if failure_kind == "harness_artifact":
        return "high", evidence
    if failure_kind == "reconstruction_artifact_suspected":
        return "high", evidence
    if failure_kind == "harness_resource_artifact":
        return "high", evidence
    if failure_kind == "libfuzzer_oom":
        return ("medium" if any(item.startswith("stack/output") for item in evidence) else "low"), evidence
    return "none", evidence


def run_agent8_fuzzer_runner(input_data: Dict[str, Any], timeout_seconds: int) -> Tuple[bool, Dict[str, Any], str]:
    binary = Path(str(input_data.get("binary_path", ""))).expanduser()
    seed_dir = Path(str(input_data.get("seed_dir", ""))).expanduser()
    output_dir = Path(str(input_data.get("output_dir") or ".")).expanduser().resolve()
    crash_dir = output_dir / "crashes"
    crash_dir.mkdir(parents=True, exist_ok=True)
    if input_data.get("campaign_eligible") is False:
        state_model = resolve_firmware_state_model(input_data, input_data)
        report = {
            "run_status": "skipped_ineligible_campaign",
            "failure_kind": "campaign_ineligible",
            "failure_subtype": "pre_fuzz_gate",
            "campaign_status": "skipped",
            "vulnerability_evidence_status": "not_applicable",
            "contract_id": state_model.get("contract_id", ""),
            "error": "Campaign is not eligible; fuzzer execution skipped.",
        }
        report_path = output_dir / "crash_report.json"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        state_report_path = output_dir / "state_runtime_report.json"
        state_report_path.write_text(
            json.dumps({"state_model_present": bool(state_model), "skipped": True}, indent=2),
            encoding="utf-8",
        )
        output = {
            "status": "success",
            "run_status": "skipped_ineligible_campaign",
            "failure_kind": "campaign_ineligible",
            "failure_subtype": "pre_fuzz_gate",
            "campaign_status": "skipped",
            "crash_report": str(report_path),
            "state_runtime_report": str(state_report_path),
            "vulnerability_evidence_status": "not_applicable",
            "error": "Campaign is not eligible; fuzzer execution skipped.",
        }
        return True, output, json.dumps(output, indent=2)
    if not binary.exists():
        return False, {"status": "error", "run_status": "failed", "error": f"Missing fuzzer binary: {binary}"}, ""
    if not seed_dir.exists():
        return False, {"status": "error", "run_status": "failed", "error": f"Missing seed dir: {seed_dir}"}, ""
    cleaned_fuzzer_artifacts = _clean_managed_fuzzer_artifacts(crash_dir)
    sink_report_path = output_dir / "sink_observation_report.json"
    cleaned_sink_observation_report = False
    if sink_report_path.exists() and sink_report_path.is_file():
        try:
            sink_report_path.unlink()
            cleaned_sink_observation_report = True
        except OSError:
            cleaned_sink_observation_report = False
    max_total_time = int(input_data.get("max_total_time") or timeout_seconds or 60)
    max_total_time = max(1, max_total_time)
    state_model = resolve_firmware_state_model(input_data, input_data)
    run_seed_dir, priority_seed_corpus = _build_agent8_priority_seed_corpus(seed_dir, output_dir, state_model)
    cmd = [
        str(binary),
        str(run_seed_dir),
        f"-max_total_time={max_total_time}",
        f"-artifact_prefix={str(crash_dir)}/",
    ]
    if input_data.get("continue_on_crash", True):
        cmd.extend(["-ignore_crashes=1", "-ignore_timeouts=1", "-ignore_ooms=1"])
    env = os.environ.copy()
    env["FIRMFUZZ_SINK_REPORT"] = str(sink_report_path)
    env["FIRMFUZZ_SINK_MAX_RECORDS"] = str(max(1, _config_int("PIPELINE", "AGENT8_MAX_OBSERVATION_SAMPLES", 64)))
    env["FIRMFUZZ_SINK_MAX_SAMPLE_BYTES"] = "1024"
    env.setdefault("FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK", "1")
    state_model_ref = str(input_data.get("firmware_state_model_path") or "")
    state_report_path = output_dir / "state_runtime_report.json"
    sandbox_runtime: Dict[str, Any] = {}
    if state_model:
        state_model_path = Path(state_model_ref).expanduser() if state_model_ref else Path()
        if not state_model_ref or not state_model_path.exists():
            state_model_path = output_dir / "firmware_state_model.runtime.json"
            state_model_path.write_text(json.dumps(state_model, indent=2, ensure_ascii=False), encoding="utf-8")
            state_model_ref = str(state_model_path)
        env["FIRMFUZZ_STATE_MODEL"] = state_model_ref
        sandbox_policy = state_model.get("filesystem_sandbox_policy")
        if isinstance(sandbox_policy, dict) and sandbox_policy.get("enabled"):
            worker_id = f"agent8_{os.getpid()}_{int(time.time())}"
            rw_root = Path(str(sandbox_policy.get("default_rw_root") or (output_dir / "fs_workers"))).expanduser()
            ro_root = Path(str(sandbox_policy.get("default_ro_root") or (output_dir / "fs_ro"))).expanduser()
            rw_base = rw_root / worker_id
            rw_base.mkdir(parents=True, exist_ok=True)
            ro_root.mkdir(parents=True, exist_ok=True)
            env[str(sandbox_policy.get("rw_base_env") or "FIRMFUZZ_FS_RW_BASE")] = str(rw_base)
            env[str(sandbox_policy.get("ro_base_env") or "FIRMFUZZ_FS_RO_BASE")] = str(ro_root)
            env[str(sandbox_policy.get("worker_id_env") or "FIRMFUZZ_WORKER_ID")] = worker_id
            sandbox_runtime = {
                "enabled": True,
                "worker_id": worker_id,
                "rw_base": str(rw_base),
                "ro_base": str(ro_root),
                "method": sandbox_policy.get("method", ""),
            }
        for item in state_model.get("environment_variables", []):
            if isinstance(item, dict) and item.get("name"):
                env.setdefault(str(item["name"]), str(item.get("default", "")))
    if not input_data.get("detect_leaks", False):
        env["ASAN_OPTIONS"] = (env.get("ASAN_OPTIONS", "") + ":detect_leaks=0").strip(":")
    started_at = time.monotonic()
    timed_out = False
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="backslashreplace",
            timeout=max_total_time + 30,
            env=env,
        )
        returncode: Optional[int] = result.returncode
        stdout = _subprocess_text(result.stdout)
        stderr = _subprocess_text(result.stderr)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = None
        stdout = _subprocess_text(exc.output)
        stderr = _subprocess_text(exc.stderr)
    elapsed_seconds = time.monotonic() - started_at
    combined = stdout + "\n" + stderr
    artifact_groups = _classify_fuzzer_artifacts(crash_dir)
    crash_files = artifact_groups["crash"]
    failure_kind, failure_subtype, run_status, error = _agent8_failure_classification(
        returncode, combined, artifact_groups, timed_out
    )
    diagnostic_confidence, diagnostic_evidence = _agent8_diagnostic_details(
        failure_kind, combined, artifact_groups
    )
    fuzzer_reported_seconds = parse_libfuzzer_done_seconds(combined)
    runtime_evidence_seconds = fuzzer_reported_seconds if fuzzer_reported_seconds is not None else elapsed_seconds
    completed_expected_runtime = runtime_evidence_seconds >= max(1.0, max_total_time * 0.98)
    if run_status == "crash_found":
        if input_data.get("continue_on_crash", True) and not completed_expected_runtime:
            run_status = "early_crash_exit"
            failure_kind = "libfuzzer_crash"
            failure_subtype = "early_exit_after_crash"
            error = "libFuzzer stopped after a crash before the requested campaign runtime."
    observation_summary = _summarize_sink_observations(sink_report_path)
    sink_observations = observation_summary["samples"]
    vulnerability_evidence = _build_vulnerability_evidence(
        state_model,
        sink_observations,
        crash_files,
        run_status,
        observation_summary=observation_summary,
    )
    artifact_detected = any(artifact_groups.values())
    artifact_origin = "initial_corpus" if "base unit:" in combined.lower() else ("unknown" if artifact_detected else "")
    vulnerability_signal = _extract_vulnerability_signal(combined, sink_observations, artifact_groups)
    if vulnerability_signal["detected"]:
        failure_kind = "vulnerability_trigger"
        failure_subtype = "confirmed_non_memory_vulnerability"
        run_status = "vulnerability_found"
        error = ""
        diagnostic_confidence = "high"
        diagnostic_evidence = list(dict.fromkeys(diagnostic_evidence + ["FIRMFUZZ_VULN_SIGNAL observed"]))
        vulnerability_evidence["evidence_status"] = "confirmed"
        vulnerability_evidence["vulnerability_signal"] = {
            "class": vulnerability_signal["class"],
            "sink": vulnerability_signal["sink"],
            "reason": vulnerability_signal["reason"],
        }
    campaign_status = "completed" if run_status in {"completed", "vulnerability_found"} else ("aborted" if artifact_detected or returncode not in {0, None} else run_status)
    vulnerability_evidence_status = str(vulnerability_evidence.get("evidence_status") or "none")
    report = {
        "command": cmd,
        "returncode": returncode,
        "run_status": run_status,
        "failure_kind": failure_kind,
        "failure_subtype": failure_subtype,
        "diagnostic_confidence": diagnostic_confidence,
        "diagnostic_evidence": diagnostic_evidence,
        "error": error,
        "elapsed_seconds": elapsed_seconds,
        "fuzzer_reported_seconds": fuzzer_reported_seconds,
        "runtime_evidence_seconds": runtime_evidence_seconds,
        "expected_runtime_seconds": max_total_time,
        "completed_expected_runtime": completed_expected_runtime,
        "artifact_detected": artifact_detected,
        "artifact_origin": artifact_origin,
        "campaign_status": campaign_status,
        "vulnerability_evidence_status": vulnerability_evidence_status,
        "vulnerability_signal_detected": bool(vulnerability_signal["detected"]),
        "vulnerability_signal_class": vulnerability_signal["class"],
        "vulnerability_signal_sink": vulnerability_signal["sink"],
        "vulnerability_signal_reason": vulnerability_signal["reason"],
        "trigger_artifacts": vulnerability_signal["trigger_artifacts"],
        "crash_files": crash_files,
        "crash_artifacts": artifact_groups["crash"],
        "oom_artifacts": artifact_groups["oom"],
        "timeout_artifacts": artifact_groups["timeout"],
        "unknown_artifacts": artifact_groups["unknown"],
        "cleaned_fuzzer_artifacts": cleaned_fuzzer_artifacts,
        "cleaned_fuzzer_artifact_count": len(cleaned_fuzzer_artifacts),
        "cleaned_sink_observation_report": cleaned_sink_observation_report,
        "priority_seed_corpus": priority_seed_corpus,
        "artifact_summary": {key + "_count": len(value) for key, value in artifact_groups.items()},
        "sink_observation_report": str(sink_report_path) if sink_report_path.exists() else "",
        "stderr_tail": stderr[-4000:],
        "stdout_tail": stdout[-2000:],
        "contract_id": state_model.get("contract_id", ""),
        "firmware_state_model_ref": state_model_ref,
        "sink_observation_summary": {
            key: value
            for key, value in observation_summary.items()
            if key not in {"samples", "observed_keys", "artifact_reasons"}
        },
        "filesystem_sandbox_runtime": sandbox_runtime,
        "vulnerability_evidence": vulnerability_evidence,
    }
    report_path = output_dir / "crash_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    state_runtime = {
        "state_model_present": bool(state_model),
        "firmware_state_model_ref": state_model_ref,
        "environment_variables": [v.get("name") for v in state_model.get("environment_variables", []) if isinstance(v, dict)],
        "filesystem_fixture_count": len(state_model.get("filesystem_fixtures", [])),
        "path_remap_count": len(state_model.get("path_remaps", [])),
        "filesystem_sandbox_runtime": sandbox_runtime,
        "sink_observation_policy_count": len(state_model.get("sink_observation", [])),
        "runtime_observation_count": observation_summary["total_count"],
        "runtime_unique_observation_count": observation_summary["unique_count"],
    }
    state_report_path.write_text(json.dumps(state_runtime, indent=2, ensure_ascii=False), encoding="utf-8")
    coverage_path = output_dir / "coverage_summary.json"
    coverage_path.write_text(json.dumps({"raw_output_tail": combined[-4000:]}, indent=2), encoding="utf-8")
    output = {
        "status": "success" if run_status in {"completed", "crash_found", "vulnerability_found"} else "failed",
        "run_status": run_status,
        "failure_kind": failure_kind,
        "failure_subtype": failure_subtype,
        "diagnostic_confidence": diagnostic_confidence,
        "diagnostic_evidence": diagnostic_evidence,
        "error": error,
        "crash_report": str(report_path),
        "coverage_summary": str(coverage_path),
        "crash_dir": str(crash_dir),
        "sink_observation_report": str(sink_report_path) if sink_report_path.exists() else "",
        "state_runtime_report": str(state_report_path),
        "vulnerability_evidence": vulnerability_evidence,
        "sink_observation_summary": {
            key: value
            for key, value in observation_summary.items()
            if key not in {"samples", "observed_keys", "artifact_reasons"}
        },
        "elapsed_seconds": elapsed_seconds,
        "fuzzer_reported_seconds": fuzzer_reported_seconds,
        "runtime_evidence_seconds": runtime_evidence_seconds,
        "expected_runtime_seconds": max_total_time,
        "completed_expected_runtime": completed_expected_runtime,
        "artifact_detected": artifact_detected,
        "artifact_origin": artifact_origin,
        "campaign_status": campaign_status,
        "vulnerability_evidence_status": vulnerability_evidence_status,
        "vulnerability_signal_detected": bool(vulnerability_signal["detected"]),
        "vulnerability_signal_class": vulnerability_signal["class"],
        "vulnerability_signal_sink": vulnerability_signal["sink"],
        "vulnerability_signal_reason": vulnerability_signal["reason"],
        "trigger_artifacts": vulnerability_signal["trigger_artifacts"],
        "artifact_summary": report["artifact_summary"],
        "crash_artifacts": artifact_groups["crash"],
        "oom_artifacts": artifact_groups["oom"],
        "timeout_artifacts": artifact_groups["timeout"],
        "cleaned_fuzzer_artifacts": cleaned_fuzzer_artifacts,
        "cleaned_fuzzer_artifact_count": len(cleaned_fuzzer_artifacts),
        "cleaned_sink_observation_report": cleaned_sink_observation_report,
        "priority_seed_corpus": priority_seed_corpus,
        "task_results": [{"command": cmd, "returncode": returncode, "elapsed_seconds": elapsed_seconds}],
    }
    return output["status"] == "success", output, combined[-8000:]


# ── IDA-NO-MCP Exporter Integration ───────────────────────────────────────

def run_ida_export(target_binary: str, export_dir: Optional[str] = None,
                   ida_path: Optional[str] = None) -> Tuple[bool, str]:
    """Run IDA-NO-MCP export directly with the configured IDA batch executable."""
    binary = Path(target_binary).expanduser().resolve()
    if not binary.exists():
        return False, f"Target binary not found: {binary}"

    ida_exe = resolve_ida_path(ida_path)
    if not ida_exe or not Path(ida_exe).exists():
        return False, "IDA executable not found. Set [IDA_NO_MCP] IDA_PATH in proj.conf or pass --ida-path."

    script_path = resolve_ida_script_path()
    if not Path(script_path).exists():
        return False, f"IDA-NO-MCP script not found: {script_path}"

    export_path = Path(export_dir or resolve_default_export_dir(str(binary))).expanduser().resolve()
    export_path.mkdir(parents=True, exist_ok=True)

    log_dir = Path(_config_value("PIPELINE", "OUTPUT_DIR", "./fuzz_outputs"))
    if not log_dir.is_absolute():
        log_dir = PROJECT_ROOT / log_dir
    log_dir = log_dir / "ida_no_mcp_logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stdout_log = log_dir / f"ida_no_mcp_{binary.name}_{timestamp}.stdout.log"
    stderr_log = log_dir / f"ida_no_mcp_{binary.name}_{timestamp}.stderr.log"

    skip_flag = "1" if _config_bool("IDA_NO_MCP", "SKIP_AUTO_ANALYSIS", False) else "0"
    force_flag = "1" if _config_bool("IDA_NO_MCP", "FORCE_REEXPORT", False) else "0"
    script_arg = f'-S"{PROJECT_ROOT / "IDANoMCP" / "ida_no_mcp_batch_runner.py"}" "{script_path}" "{export_path}" {skip_flag} {force_flag}'
    cmd = [ida_exe, "-A", script_arg, str(binary)]

    env = os.environ.copy()
    env.setdefault("TVHEADLESS", "1")
    ida_dir = str(Path(ida_exe).resolve().parent)
    env["LD_LIBRARY_PATH"] = ida_dir + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")

    timeout = _config_int("IDA_NO_MCP", "EXPORT_TIMEOUT", 1800)
    print(f"  Running IDA-NO-MCP export: {' '.join(shlex.quote(c) for c in cmd)}")
    print(f"  IDA stdout log: {stdout_log}")
    print(f"  IDA stderr log: {stderr_log}")
    with stdout_log.open("w", encoding="utf-8") as stdout, stderr_log.open("w", encoding="utf-8") as stderr:
        result = subprocess.run(cmd, stdout=stdout, stderr=stderr, text=True, timeout=timeout, env=env)

    required = [export_path / "imports.txt", export_path / "exports.txt", export_path / "strings.txt"]
    decompile_dir = export_path / "decompile"
    if result.returncode == 0 and all(p.exists() for p in required) and decompile_dir.exists():
        return True, str(export_path)

    stderr_tail = stderr_log.read_text(encoding="utf-8", errors="replace")[-2000:] if stderr_log.exists() else ""
    stdout_tail = stdout_log.read_text(encoding="utf-8", errors="replace")[-2000:] if stdout_log.exists() else ""
    return False, (
        f"IDA export failed with code {result.returncode}. "
        f"stdout log: {stdout_log}; stderr log: {stderr_log}; "
        f"stderr tail: {stderr_tail[:1000]}; stdout tail: {stdout_tail[:1000]}"
    )


# ── Pipeline Execution ─────────────────────────────────────────────────────

def apply_runtime_overrides(
    pipeline_state: Dict[str, Any],
    pipeline: Dict[str, Any],
    fuzz_time: Optional[int] = None,
    max_contracts: Optional[int] = None,
    semantic_analysis: Optional[str] = None,
    semantic_analysis_budget: Optional[int] = None,
    agent3_max_paths_per_sink: Optional[int] = None,
    agent3_max_path_depth: Optional[int] = None,
) -> None:
    defaults = pipeline.get("defaults", {})
    if fuzz_time is not None:
        pipeline_state["fuzz_max_total_time"] = int(fuzz_time)
    if max_contracts is not None:
        pipeline_state["max_reconstruction_contracts"] = max(1, int(max_contracts))
    if semantic_analysis is not None:
        pipeline_state["semantic_analysis_mode"] = semantic_analysis
    if semantic_analysis_budget is not None:
        pipeline_state["semantic_analysis_budget"] = max(1, int(semantic_analysis_budget))
    if agent3_max_paths_per_sink is not None:
        pipeline_state["agent3_max_paths_per_sink"] = max(1, int(agent3_max_paths_per_sink))
    if agent3_max_path_depth is not None:
        pipeline_state["agent3_max_path_depth"] = max(1, int(agent3_max_path_depth))

    pipeline_state.setdefault(
        "fuzz_max_total_time",
        _config_int("PIPELINE", "FUZZ_MAX_TOTAL_TIME", int(defaults.get("fuzz_max_total_time", 21600))),
    )
    pipeline_state.setdefault("fuzz_continue_on_crash", _config_bool("PIPELINE", "FUZZ_CONTINUE_ON_CRASH", True))
    pipeline_state.setdefault("fuzz_max_crashes", _config_int("PIPELINE", "FUZZ_MAX_CRASHES", 50))
    pipeline_state.setdefault("fuzz_detect_leaks", _config_bool("PIPELINE", "FUZZ_DETECT_LEAKS", False))
    pipeline_state.setdefault(
        "max_output_slices",
        _config_int("PIPELINE", "MAX_SLICES", int(defaults.get("max_slices", 50))),
    )
    pipeline_state.setdefault(
        "agent3_max_paths_per_sink",
        _config_int("PIPELINE", "AGENT3_MAX_PATHS_PER_SINK", int(defaults.get("agent3_max_paths_per_sink", 8))),
    )
    pipeline_state.setdefault(
        "agent3_max_path_depth",
        _config_int("PIPELINE", "AGENT3_MAX_PATH_DEPTH", int(defaults.get("agent3_max_path_depth", 32))),
    )
    pipeline_state.setdefault(
        "max_reconstruction_contracts",
        max(
            1,
            _config_int(
                "PIPELINE",
                "MAX_RECONSTRUCTION_CONTRACTS",
                int(defaults.get("max_reconstruction_contracts", 1)),
            ),
        ),
    )
    pipeline_state.setdefault(
        "semantic_analysis_mode",
        _config_value("PIPELINE", "SEMANTIC_ANALYSIS", str(defaults.get("semantic_analysis_mode", "llm"))),
    )
    pipeline_state.setdefault(
        "semantic_analysis_budget",
        max(
            1,
            _config_int(
                "PIPELINE",
                "SEMANTIC_ANALYSIS_BUDGET",
                int(defaults.get("semantic_analysis_budget", 20)),
            ),
        ),
    )


def initialize_pipeline_state(
    pipeline: Dict[str, Any],
    ida_export_dir: str,
    target_binary: str,
    output_dir: str,
    fuzz_time: Optional[int],
    max_contracts: Optional[int],
    semantic_analysis: Optional[str],
    semantic_analysis_budget: Optional[int],
    agent3_max_paths_per_sink: Optional[int],
    agent3_max_path_depth: Optional[int],
) -> Tuple[Dict[str, Any], Path, Path]:
    output_base = Path(output_dir).expanduser().resolve()
    output_base.mkdir(parents=True, exist_ok=True)
    pipeline_state: Dict[str, Any] = {
        "target_binary": target_binary,
        "ida_export_dir": ida_export_dir,
        "output_dir": str(output_base),
        "pipeline_started": datetime.now().isoformat(),
        "completed_phases": [],
        "failed_phases": [],
        "agent_outputs": {},
        "semantic_contracts": [],
        "evidence_gates": [],
        "gate_summary": {"pass": 0, "warn": 0, "fail": 0},
        "pipeline_quality": "running",
    }
    apply_runtime_overrides(
        pipeline_state,
        pipeline,
        fuzz_time=fuzz_time,
        max_contracts=max_contracts,
        semantic_analysis=semantic_analysis,
        semantic_analysis_budget=semantic_analysis_budget,
        agent3_max_paths_per_sink=agent3_max_paths_per_sink,
        agent3_max_path_depth=agent3_max_path_depth,
    )
    state_path = output_base / "pipeline_state.json"
    state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
    return pipeline_state, output_base, state_path


def load_and_prepare_resume_state(
    pipeline: Dict[str, Any],
    resume_state_path: str,
    ida_export_dir: str,
    target_binary: str,
    start_phase: int,
    fuzz_time: Optional[int],
    max_contracts: Optional[int],
    semantic_analysis: Optional[str],
    semantic_analysis_budget: Optional[int],
    agent3_max_paths_per_sink: Optional[int],
    agent3_max_path_depth: Optional[int],
) -> Tuple[Dict[str, Any], Path, Path, str, str]:
    state_path = Path(resume_state_path).expanduser().resolve()
    pipeline_state = load_json(state_path)
    output_base = Path(pipeline_state.get("output_dir") or state_path.parent).expanduser().resolve()
    target_binary = target_binary or pipeline_state.get("target_binary", "")
    ida_export_dir = ida_export_dir or pipeline_state.get("ida_export_dir", "")
    rewind_state_for_phase(pipeline_state, pipeline, start_phase)
    sync_state_from_completed_agent_outputs(pipeline_state)
    pipeline_state["pipeline_quality"] = "running"
    pipeline_state["pipeline_resumed"] = datetime.now().isoformat()
    apply_runtime_overrides(
        pipeline_state,
        pipeline,
        fuzz_time=fuzz_time,
        max_contracts=max_contracts,
        semantic_analysis=semantic_analysis,
        semantic_analysis_budget=semantic_analysis_budget,
        agent3_max_paths_per_sink=agent3_max_paths_per_sink,
        agent3_max_path_depth=agent3_max_path_depth,
    )
    return pipeline_state, output_base, state_path, ida_export_dir, target_binary


def print_pipeline_banner(
    pipeline: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    ida_export_dir: str,
    output_base: Path,
    target_binary: str,
) -> None:
    print(f"\n{'='*60}")
    print(f"  Firm-Slice-Fuzz Pipeline v{pipeline['version']}")
    print(f"  IDA Export: {ida_export_dir}")
    print(f"  Output:     {output_base}")
    if target_binary:
        print(f"  Binary:     {target_binary}")
    print(f"  Max Contracts: {pipeline_state.get('max_reconstruction_contracts', 1)}")
    print(
        "  Agent3 BFS: "
        f"{pipeline_state.get('agent3_max_paths_per_sink', 8)} paths/sink, "
        f"depth {pipeline_state.get('agent3_max_path_depth', 32)}"
    )
    print(f"  Semantic Analysis: {pipeline_state.get('semantic_analysis_mode', 'llm')}")
    print(f"{'='*60}\n")


def execute_phase_agents(
    phase: Dict[str, Any],
    pipeline: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    state_path: Path,
    phase_dir: Path,
    agent_timeout: int,
    verbose: bool,
) -> Optional[str]:
    phase_num = int(phase["phase"])
    phase_results: Dict[str, Any] = {}
    phase_success = True
    phase_should_stop = False

    for agent_id in phase["agents"]:
        success, output, raw = execute_agent(
            agent_id=agent_id,
            pipeline_state=pipeline_state,
            phase_dir=phase_dir,
            timeout_seconds=agent_timeout,
            verbose=verbose,
        )
        phase_results[agent_id] = {"success": success, "output": output, "raw": raw[:500] if raw else ""}
        pipeline_state["agent_outputs"][agent_id] = phase_results[agent_id]
        phase_should_stop = apply_post_agent_gates(
            agent_id=agent_id,
            pipeline_state=pipeline_state,
            state_path=state_path,
        ) or phase_should_stop
        if isinstance(output, dict):
            output_path = phase_dir / sanitize_filename(agent_id) / f"{sanitize_filename(agent_id)}_output.json"
            if output_path.parent.exists():
                output_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")

        if not success:
            phase_success = False
            print(f"  [FAIL] {agent_id}: {output.get('error', 'unknown error')[:200]}")
            if agent_id in pipeline["orchestration"].get("stop_on_failure", []):
                print(f"  ⚠ {agent_id} is critical. Pipeline stopping.")
                pipeline_state["failed_phases"].append(phase_num)
                pipeline_state["pipeline_quality"] = "failed_critical_agent"
                state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
                return "failed_critical_agent"
            break

        if phase_should_stop:
            print(f"  [GATE] Evidence gate rejected continuation after {agent_id}.")
            pipeline_state["failed_phases"].append(phase_num)
            pipeline_state["pipeline_quality"] = "failed_evidence_gate"
            state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
            return "failed_evidence_gate"

    pipeline_state["agent_outputs"].update(phase_results)
    if phase_success:
        pipeline_state["completed_phases"].append(phase_num)
    else:
        pipeline_state["failed_phases"].append(phase_num)

    if phase_should_stop:
        print("  [GATE] Evidence gate rejected continuation for this phase.")
        pipeline_state["failed_phases"].append(phase_num)
        pipeline_state["pipeline_quality"] = "failed_evidence_gate"
        state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
        return "failed_evidence_gate"

    state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
    return None


def execute_root_phase(
    phase: Dict[str, Any],
    pipeline: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    state_path: Path,
    output_base: Path,
    dry_run: bool,
    agent_timeout: int,
    verbose: bool,
) -> Optional[str]:
    phase_num = int(phase["phase"])
    agents = phase["agents"]
    parallel_flag = " [PARALLEL]" if phase.get("parallel", False) else ""
    print(f"\n── Phase {phase_num}: {', '.join(agents)}{parallel_flag} ──")
    if phase.get("description"):
        print(f"   {phase.get('description')}")
    print()

    phase_dir = output_base / f"phase_{phase_num:02d}"
    phase_dir.mkdir(exist_ok=True)

    if dry_run:
        for agent_id in agents:
            cfg = load_agent_config(agent_id)
            print(f"  [DRY-RUN] Would execute: {cfg['name']} ({agent_id})")
            print(f"    Input: {list(cfg.get('input_schema', {}).get('properties', {}).keys())}")
            print(f"    Output: {list(cfg.get('output_schema', {}).get('properties', {}).keys())}")
        pipeline_state["completed_phases"].append(phase_num)
        return None

    return execute_phase_agents(
        phase=phase,
        pipeline=pipeline,
        pipeline_state=pipeline_state,
        state_path=state_path,
        phase_dir=phase_dir,
        agent_timeout=agent_timeout,
        verbose=verbose,
    )


def maybe_enter_campaign_mode(
    phase_num: int,
    pipeline: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    state_path: Path,
    output_base: Path,
    dry_run: bool,
    agent_timeout: int,
    verbose: bool,
    stop_after_phase: Optional[int] = None,
) -> bool:
    if phase_num < 3:
        return False
    if dry_run:
        print(f"\n── Phase {phase_num}-7: per-contract campaigns ──")
        print(
            "  [DRY-RUN] Would rank semantic contracts and run "
            f"up to {pipeline_state.get('max_reconstruction_contracts', 1)} independent campaigns."
        )
        for pn in range(3, 8):
            if pn not in pipeline_state["completed_phases"]:
                pipeline_state["completed_phases"].append(pn)
        return True
    run_campaign_targets(
        pipeline_state=pipeline_state,
        pipeline=pipeline,
        state_path=state_path,
        output_base=output_base,
        start_phase=phase_num,
        agent_timeout=agent_timeout,
        verbose=verbose,
        stop_after_phase=stop_after_phase,
    )
    return True


def finalize_pipeline_state(
    pipeline: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    state_path: Path,
    output_base: Path,
) -> Dict[str, Any]:
    pipeline_state["pipeline_finished"] = datetime.now().isoformat()
    all_phases = len(pipeline["orchestration"]["execution_order"])
    completed = len(pipeline_state["completed_phases"])
    pipeline_state["pipeline_quality"] = (
        "success" if completed >= all_phases and not pipeline_state.get("failed_phases") else "partial"
    )
    state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n{'='*60}")
    print(f"  Pipeline Complete: {completed}/{all_phases} phases")
    print(f"  Output: {output_base}")
    print(f"{'='*60}")
    return pipeline_state


def run_pipeline(
    ida_export_dir: str,
    target_binary: str = "",
    output_dir: str = "./pipeline_output",
    start_phase: int = 1,
    dry_run: bool = False,
    verbose: bool = False,
    agent_timeout: int = 600,
    resume_state_path: Optional[str] = None,
    fuzz_time: Optional[int] = None,
    max_contracts: Optional[int] = None,
    semantic_analysis: Optional[str] = None,
    semantic_analysis_budget: Optional[int] = None,
    agent3_max_paths_per_sink: Optional[int] = None,
    agent3_max_path_depth: Optional[int] = None,
    stop_after_phase: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute the full pipeline using compact per-agent input views."""
    pipeline = load_pipeline_config()
    if resume_state_path:
        pipeline_state, output_base, state_path, ida_export_dir, target_binary = load_and_prepare_resume_state(
            pipeline=pipeline,
            resume_state_path=resume_state_path,
            ida_export_dir=ida_export_dir,
            target_binary=target_binary,
            start_phase=start_phase,
            fuzz_time=fuzz_time,
            max_contracts=max_contracts,
            semantic_analysis=semantic_analysis,
            semantic_analysis_budget=semantic_analysis_budget,
            agent3_max_paths_per_sink=agent3_max_paths_per_sink,
            agent3_max_path_depth=agent3_max_path_depth,
        )
    else:
        pipeline_state, output_base, state_path = initialize_pipeline_state(
            pipeline=pipeline,
            ida_export_dir=ida_export_dir,
            target_binary=target_binary,
            output_dir=output_dir,
            fuzz_time=fuzz_time,
            max_contracts=max_contracts,
            semantic_analysis=semantic_analysis,
            semantic_analysis_budget=semantic_analysis_budget,
            agent3_max_paths_per_sink=agent3_max_paths_per_sink,
            agent3_max_path_depth=agent3_max_path_depth,
        )

    print_pipeline_banner(pipeline, pipeline_state, ida_export_dir, output_base, target_binary)

    for phase in pipeline["orchestration"]["execution_order"]:
        phase_num = phase["phase"]
        if phase_num < start_phase:
            continue
        if maybe_enter_campaign_mode(
            phase_num=phase_num,
            pipeline=pipeline,
            pipeline_state=pipeline_state,
            state_path=state_path,
            output_base=output_base,
            dry_run=dry_run,
            agent_timeout=agent_timeout,
            verbose=verbose,
            stop_after_phase=stop_after_phase,
        ):
            break
        stop_reason = execute_root_phase(
            phase=phase,
            pipeline=pipeline,
            pipeline_state=pipeline_state,
            state_path=state_path,
            output_base=output_base,
            dry_run=dry_run,
            agent_timeout=agent_timeout,
            verbose=verbose,
        )
        if stop_reason:
            return pipeline_state
    return finalize_pipeline_state(pipeline, pipeline_state, state_path, output_base)


def run_campaign_targets(
    pipeline_state: Dict[str, Any],
    pipeline: Dict[str, Any],
    state_path: Path,
    output_base: Path,
    start_phase: int,
    agent_timeout: int,
    verbose: bool,
    stop_after_phase: Optional[int] = None,
) -> None:
    """Schedule isolated, resumable Agent4--8 campaigns for selected contracts.

    Each contract owns a stable checkpoint under ``contracts/<contract_id>``.
    A resumed run reuses only artifacts that belong to the same contract and
    slice; otherwise it rewinds to the earliest missing prerequisite.  The
    parent state aggregates execution health separately from vulnerability
    evidence, because a rejected artifact is a valid campaign outcome.
    """
    max_contracts = max(1, int(pipeline_state.get("max_reconstruction_contracts", 1)))
    agent3_output = (
        (pipeline_state.get("agent_outputs", {}).get("agent3_call_graph_slicer") or {}).get("output") or {}
    )
    slices = [s for s in agent3_output.get("slices", []) if isinstance(s, dict)]
    contracts = [c for c in pipeline_state.get("semantic_contracts", []) if isinstance(c, dict)]
    # Prefer semantic likelihood, but retain deterministic fallback coverage.
    ranked = select_campaign_contracts(slices, contracts, max_contracts)
    pipeline_state["ranked_contracts"] = [compact_ranked_contract(r) for r in ranked]
    pipeline_state["campaign_targets"] = []

    if not ranked:
        if 3 not in pipeline_state["failed_phases"]:
            pipeline_state["failed_phases"].append(3)
        pipeline_state["pipeline_quality"] = "failed_no_ranked_contracts"
        state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
        return

    contracts_dir = output_base / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    write_campaign_manifest(contracts_dir, ranked, start_phase)

    for ranked_target in ranked:
        contract_id = str(ranked_target["contract_id"])
        # Contract identity, rather than a mutable rank, owns the checkpoint.
        target_dir = contracts_dir / sanitize_filename(contract_id)
        target_dir.mkdir(parents=True, exist_ok=True)
        target_state_path = target_dir / "pipeline_state.json"
        target_state, effective_start = load_or_initialize_campaign_target(
            pipeline_state,
            pipeline,
            ranked_target,
            target_dir,
            target_state_path,
            start_phase,
        )
        target_state_path.write_text(json.dumps(target_state, indent=2, ensure_ascii=False), encoding="utf-8")

        print(f"\n── Campaign Target {ranked_target['rank']}: {contract_id} ──")
        print(f"   {ranked_target.get('entry', '')} -> {ranked_target.get('sink', '')}")
        print(f"   Score: {ranked_target.get('score', 0)} ({ranked_target.get('selection_strategy', '')})")
        print(f"   Output: {target_dir}")
        if effective_start != max(3, start_phase):
            print(f"   Resume fallback: phase {effective_start} (missing prerequisite artifact)")

        if effective_start > 7:
            target_status = _campaign_status_from_checkpoint(target_state)
            print("   Reusing existing terminal Phase 3 checkpoint.")
        else:
            target_status = run_campaign_target_phases(
                target_state,
                pipeline,
                target_dir,
                target_state_path,
                effective_start,
                agent_timeout,
                verbose,
                stop_after_phase=stop_after_phase,
            )
        target_state["pipeline_finished"] = datetime.now().isoformat()
        target_state["pipeline_quality"] = "success" if target_status == "completed" else "partial"
        target_state_path.write_text(json.dumps(target_state, indent=2, ensure_ascii=False), encoding="utf-8")
        pipeline_state["campaign_targets"].append(
            summarize_campaign_target(target_state, target_state_path, target_status)
        )
        state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")

    pipeline_state["campaign_summary"] = summarize_campaigns(pipeline_state["campaign_targets"])
    pipeline_state["campaign_phase_summary"] = summarize_campaign_phases(pipeline_state["campaign_targets"])
    # A parent phase is complete only when every selected contract completed it.
    update_parent_campaign_phase_status(pipeline_state, pipeline_state["campaign_phase_summary"])
    state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")


def select_campaign_contracts(
    slices: List[Dict[str, Any]],
    contracts: List[Dict[str, Any]],
    max_contracts: int,
) -> List[Dict[str, Any]]:
    """Choose Top-K contracts, preferring Agent3.5 evidence with safe fallback."""
    limit = max(1, int(max_contracts))
    likelihood_ranked = rank_contract_candidates_by_likelihood(slices, contracts, len(contracts))
    deterministic_ranked = rank_contract_candidates(slices, contracts, len(contracts))
    candidate_pool: List[Dict[str, Any]] = []
    seen = set()

    def add(candidates: List[Dict[str, Any]], strategy: str) -> None:
        for item in candidates:
            contract_id = str(item.get("contract_id") or "")
            if not contract_id or contract_id in seen or not item.get("slice"):
                continue
            chosen = copy.deepcopy(item)
            chosen["selection_strategy"] = strategy
            candidate_pool.append(chosen)
            seen.add(contract_id)

    add(
        [item for item in likelihood_ranked if item.get("vulnerability_likelihood", {}).get("recommended_for_reconstruction")],
        "agent35_likelihood",
    )
    add(likelihood_ranked, "agent35_likelihood")
    add(deterministic_ranked, "deterministic_fallback")

    selected = select_ranked_contracts_coverage_aware(candidate_pool, limit)
    for rank, item in enumerate(selected, start=1):
        item["rank"] = rank
        item["selection_rank"] = rank
    return selected


def write_campaign_manifest(contracts_dir: Path, ranked: List[Dict[str, Any]], start_phase: int) -> None:
    """Record Top-K provenance independently from mutable parent pipeline state."""
    manifest = {
        "version": 1,
        "updated_at": datetime.now().isoformat(),
        "requested_start_phase": int(start_phase),
        "targets": [
            {
                **compact_ranked_contract(item),
                "state_path": str(contracts_dir / sanitize_filename(str(item["contract_id"])) / "pipeline_state.json"),
            }
            for item in ranked
        ],
    }
    (contracts_dir / "campaign_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def _target_state_matches_ranked_target(target_state: Dict[str, Any], ranked_target: Dict[str, Any]) -> bool:
    target = target_state.get("campaign_target") if isinstance(target_state.get("campaign_target"), dict) else {}
    return (
        str(target.get("contract_id") or "") == str(ranked_target.get("contract_id") or "")
        and str(target.get("selected_slice_id") or "") == str(ranked_target.get("selected_slice_id") or "")
    )


def _campaign_phase_artifacts_valid(target_state: Dict[str, Any], phase_num: int) -> bool:
    """Check the minimum reusable evidence for a completed target phase."""
    outputs = target_state.get("agent_outputs") or {}
    phase_agents = {
        3: ["agent4_decompiler"],
        4: ["agent45_state_modeler"],
        5: ["agent5_fuzzer_generator"],
        6: ["agent6_compiler"],
        7: ["agent7_seed_generator", "agent8_fuzzer_runner"],
    }.get(phase_num, [])
    if phase_num not in target_state.get("completed_phases", []):
        return False
    for agent_id in phase_agents:
        result = outputs.get(agent_id) if isinstance(outputs.get(agent_id), dict) else {}
        if not result.get("success"):
            return False

    if phase_num == 3:
        output = ((outputs.get("agent4_decompiler") or {}).get("output") or {})
        source_resolution = _resolve_reconstruction_source_files(target_state, output)
        return bool(source_resolution.get("source_files_resolved")) and not bool(
            source_resolution.get("source_files_missing") or source_resolution.get("source_files_ambiguous")
        )
    if phase_num == 4:
        output = ((outputs.get("agent45_state_modeler") or {}).get("output") or {})
        return bool(resolve_firmware_state_model(output, target_state))
    if phase_num == 5:
        driver = ((outputs.get("agent5_fuzzer_generator") or {}).get("output") or {}).get("fuzzer_driver")
        return bool(driver) and Path(str(driver)).exists()
    if phase_num == 6:
        output = ((outputs.get("agent6_compiler") or {}).get("output") or {})
        binary = output.get("binary_path")
        return (
            output.get("compilation_status") == "success"
            and output.get("compile_accuracy_status") == "accurate"
            and bool(output.get("campaign_eligible"))
            and bool(binary)
            and Path(str(binary)).exists()
        )
    if phase_num == 7:
        output = ((outputs.get("agent8_fuzzer_runner") or {}).get("output") or {})
        return output.get("run_status") in {"completed", "crash_found"} and bool(output.get("state_runtime_report"))
    return False


def _effective_campaign_start_phase(target_state: Dict[str, Any], requested_start_phase: int) -> int:
    requested = max(3, int(requested_start_phase))
    for phase_num in range(3, requested):
        if not _campaign_phase_artifacts_valid(target_state, phase_num):
            return phase_num
    return requested


def _campaign_phase_terminal(target_state: Dict[str, Any], phase_num: int) -> bool:
    """Return True when a contract checkpoint already has a final phase outcome."""
    key = str(int(phase_num))
    status = str((target_state.get("campaign_phase_status") or {}).get(key) or "")
    if status in {"completed", "failed", "rejected"}:
        return True
    if phase_num in target_state.get("completed_phases", []) or phase_num in target_state.get("failed_phases", []):
        outputs = target_state.get("agent_outputs") if isinstance(target_state.get("agent_outputs"), dict) else {}
        return bool(outputs.get("agent4_decompiler")) if int(phase_num) == 3 else True
    return False


def _campaign_status_from_checkpoint(target_state: Dict[str, Any]) -> str:
    phase_status = str((target_state.get("campaign_phase_status") or {}).get("3") or "")
    if phase_status == "rejected":
        return "rejected_after_agent4_decompiler"
    if phase_status == "failed":
        return "failed_agent4_decompiler"
    if 3 in target_state.get("failed_phases", []):
        gates = [
            gate for gate in target_state.get("evidence_gates") or []
            if isinstance(gate, dict) and gate.get("gate") == "reconstruction"
        ]
        return "rejected_after_agent4_decompiler" if gates and gates[-1].get("status") == "fail" else "failed_agent4_decompiler"
    return "completed" if all(phase in target_state.get("completed_phases", []) for phase in range(3, 8)) else "reused_phase3_checkpoint"


def load_or_initialize_campaign_target(
    pipeline_state: Dict[str, Any],
    pipeline: Dict[str, Any],
    ranked_target: Dict[str, Any],
    target_dir: Path,
    target_state_path: Path,
    requested_start_phase: int,
) -> Tuple[Dict[str, Any], int]:
    """Load a compatible target checkpoint or create a clean contract state."""
    requested = max(3, int(requested_start_phase))
    target_state: Optional[Dict[str, Any]] = None
    if target_state_path.exists():
        try:
            loaded = load_json(target_state_path)
            if _target_state_matches_ranked_target(loaded, ranked_target):
                target_state = loaded
        except (OSError, json.JSONDecodeError):
            target_state = None

    if target_state is None:
        target_state = build_campaign_target_state(pipeline_state, ranked_target, target_dir)
        effective_start = 3
        resume_mode = "fresh"
    elif requested == 3 and _campaign_phase_terminal(target_state, 3):
        target_state["output_dir"] = str(target_dir)
        target_state["campaign_target"] = compact_ranked_contract(ranked_target)
        effective_start = 8
        resume_mode = "reused_phase3_terminal_checkpoint"
    else:
        effective_start = _effective_campaign_start_phase(target_state, requested)
        rewind_state_for_phase(target_state, pipeline, effective_start)
        target_state["output_dir"] = str(target_dir)
        target_state["campaign_target"] = compact_ranked_contract(ranked_target)
        target_state.pop("pipeline_finished", None)
        resume_mode = "reused_checkpoint"

    target_state.setdefault("resume_history", []).append(
        {
            "at": datetime.now().isoformat(),
            "requested_start_phase": requested,
            "effective_start_phase": effective_start,
            "mode": resume_mode,
        }
    )
    return target_state, effective_start


def run_campaign_target_phases(
    target_state: Dict[str, Any],
    pipeline: Dict[str, Any],
    target_dir: Path,
    target_state_path: Path,
    start_phase: int,
    agent_timeout: int,
    verbose: bool,
    stop_after_phase: Optional[int] = None,
) -> str:
    """Run dependent downstream phases for one contract and checkpoint each boundary."""
    target_status = "completed"
    phase_statuses = target_state.setdefault("campaign_phase_status", {})
    for phase in pipeline["orchestration"]["execution_order"]:
        phase_num = int(phase.get("phase", 0))
        if phase_num < max(3, start_phase):
            continue
        agents = phase["agents"]
        desc = phase.get("description", "")
        print(f"\n  ── Target Phase {phase_num}: {', '.join(agents)} ──")
        if desc:
            print(f"     {desc}")

        phase_dir = target_dir / f"phase_{phase_num:02d}"
        phase_dir.mkdir(exist_ok=True)
        phase_success = True
        # Agent8 consumes Agent7's seed_dir, so phase-7 agents are deliberately ordered.
        for agent_id in agents:
            success, output, raw = execute_agent(
                agent_id=agent_id,
                pipeline_state=target_state,
                phase_dir=phase_dir,
                timeout_seconds=agent_timeout,
                verbose=verbose,
            )
            target_state["agent_outputs"][agent_id] = {
                "success": success,
                "output": output,
                "raw": raw[:500] if raw else "",
            }
            gate_stops = apply_post_agent_gates(agent_id, target_state, target_state_path)
            if isinstance(output, dict):
                output_path = phase_dir / sanitize_filename(agent_id) / f"{sanitize_filename(agent_id)}_output.json"
                if output_path.parent.exists():
                    output_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
            if not success:
                phase_success = False
                target_status = f"failed_{agent_id}"
                print(f"    [FAIL] {agent_id}: {str(output.get('error', 'unknown error'))[:200]}")
                break
            if gate_stops:
                phase_success = False
                target_status = f"rejected_after_{agent_id}"
                print(f"    [GATE] Evidence gate rejected continuation after {agent_id}.")
                break

        if phase_success:
            if phase_num not in target_state["completed_phases"]:
                target_state["completed_phases"].append(phase_num)
            phase_statuses[str(phase_num)] = "completed"
        else:
            if phase_num not in target_state["failed_phases"]:
                target_state["failed_phases"].append(phase_num)
            phase_statuses[str(phase_num)] = "rejected" if target_status.startswith("rejected_after_") else "failed"
        target_state_path.write_text(json.dumps(target_state, indent=2, ensure_ascii=False), encoding="utf-8")
        if not phase_success:
            break
        if stop_after_phase is not None and phase_num >= int(stop_after_phase):
            target_status = f"stopped_after_phase_{phase_num}"
            break
    return target_status


def build_campaign_target_state(
    pipeline_state: Dict[str, Any],
    ranked_target: Dict[str, Any],
    target_dir: Path,
) -> Dict[str, Any]:
    """Create an isolated state where downstream agents see exactly one contract.

    The synthetic Agent3 output is deliberate: Agent4--8 retain the normal
    upstream interface while being prevented from accidentally consuming a
    different contract from the parent discovery state.
    """
    target_state = copy.deepcopy(pipeline_state)
    contract = copy.deepcopy(ranked_target["contract"])
    slice_item = copy.deepcopy(ranked_target["slice"])
    target_state["output_dir"] = str(target_dir)
    target_state["completed_phases"] = [p for p in target_state.get("completed_phases", []) if int(p) < 3]
    target_state["failed_phases"] = []
    target_state["semantic_contracts"] = [contract]
    target_state["evidence_gates"] = []
    target_state["gate_summary"] = {"pass": 0, "warn": 0, "fail": 0}
    target_state["firmware_state_model"] = {}
    target_state["campaign_target"] = compact_ranked_contract(ranked_target)
    target_state["agent_outputs"] = {
        aid: copy.deepcopy(result)
        for aid, result in (pipeline_state.get("agent_outputs") or {}).items()
        if aid in {"agent1_entry_identifier", "agent2_sink_identifier"}
    }
    target_state["agent_outputs"]["agent3_call_graph_slicer"] = {
        "success": True,
        "output": {
            "status": "success",
            "slices": [slice_item],
            "semantic_contracts": [contract],
            "semantic_validations": [],
            "total_slices_found": 1,
            "timed_out_roots": [],
            "skipped_roots": [],
        },
        "raw": "",
    }
    return target_state


def summarize_campaign_target(target_state: Dict[str, Any], state_path: Path, status: str) -> Dict[str, Any]:
    target = target_state.get("campaign_target", {})
    outputs = target_state.get("agent_outputs") or {}
    agent8 = ((outputs.get("agent8_fuzzer_runner") or {}).get("output") or {})
    sink_report = ""
    crash_report = ""
    crash_found = False
    sink_observed = False
    vulnerability_evidence: Dict[str, Any] = {}
    if isinstance(agent8, dict):
        crash_report = str(agent8.get("crash_report") or "")
        sink_report = str(agent8.get("sink_observation_report") or "")
        crash_found = agent8.get("run_status") == "crash_found"
        vulnerability_evidence = (
            agent8.get("vulnerability_evidence")
            if isinstance(agent8.get("vulnerability_evidence"), dict)
            else {}
        )
        observation_summary = (
            vulnerability_evidence.get("observation_summary")
            if isinstance(vulnerability_evidence.get("observation_summary"), dict)
            else {}
        )
        sink_observed = bool(vulnerability_evidence.get("observations")) or int(observation_summary.get("total_count") or 0) > 0
        if not sink_observed and sink_report:
            sink_observed = Path(sink_report).expanduser().exists()
    agent6 = ((outputs.get("agent6_compiler") or {}).get("output") or {})
    evidence_status = str(vulnerability_evidence.get("evidence_status") or "none")
    classes = [str(c) for c in vulnerability_evidence.get("classes") or [] if str(c).strip()]
    primary_class = str(vulnerability_evidence.get("primary_class") or (classes[0] if classes else ""))
    return {
        **target,
        "status": status,
        "state_path": str(state_path),
        "output_dir": str(target_state.get("output_dir", "")),
        "reconstructed": "agent4_decompiler" in outputs and bool(outputs["agent4_decompiler"].get("success")),
        "compiled": isinstance(agent6, dict) and agent6.get("compilation_status") == "success",
        "campaign_eligible": bool(agent6.get("campaign_eligible")) if isinstance(agent6, dict) else False,
        "fuzz_completed": isinstance(agent8, dict)
        and agent8.get("run_status") in {"completed", "crash_found", "vulnerability_found"},
        "execution_completed": status == "completed",
        "primary_vulnerability_class": primary_class,
        "vulnerability_classes": classes,
        "vulnerability_evidence_status": evidence_status,
        "vulnerability_candidate": evidence_status == "candidate",
        "vulnerability_confirmed": evidence_status == "confirmed",
        "artifact_rejection_reason": str(vulnerability_evidence.get("artifact_rejection_reason") or ""),
        "missing_requirements": list(vulnerability_evidence.get("missing_requirements") or []),
        "crash_found": crash_found,
        "sink_observed": sink_observed,
        "sink_hit": sink_observed,
        "crash_report": crash_report,
        "sink_observation_report": sink_report,
        "gate_summary": target_state.get("gate_summary", {}),
        "completed_phases": list(target_state.get("completed_phases", [])),
        "failed_phases": list(target_state.get("failed_phases", [])),
        "campaign_phase_status": copy.deepcopy(target_state.get("campaign_phase_status", {})),
    }


def summarize_campaigns(targets: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_class: Dict[str, Dict[str, int]] = {}
    for target in targets:
        classes = target.get("vulnerability_classes") or []
        if not classes:
            primary = str(target.get("primary_vulnerability_class") or target.get("category") or "unknown")
            classes = [primary] if primary else ["unknown"]
        for cls in classes:
            key = str(cls or "unknown")
            bucket = by_class.setdefault(
                key,
                {
                    "attempted": 0,
                    "candidate": 0,
                    "confirmed": 0,
                    "rejected": 0,
                    "crash_found": 0,
                    "sink_observed": 0,
                },
            )
            bucket["attempted"] += 1
            if target.get("vulnerability_evidence_status") == "candidate":
                bucket["candidate"] += 1
            if target.get("vulnerability_evidence_status") == "confirmed":
                bucket["confirmed"] += 1
            if target.get("vulnerability_evidence_status") == "rejected":
                bucket["rejected"] += 1
            if target.get("crash_found"):
                bucket["crash_found"] += 1
            if target.get("sink_observed"):
                bucket["sink_observed"] += 1
    return {
        "attempted_contracts": len(targets),
        "execution_completed": sum(1 for t in targets if t.get("execution_completed")),
        "execution_failed": sum(1 for t in targets if not t.get("execution_completed")),
        "evidence_rejected": sum(1 for t in targets if t.get("vulnerability_evidence_status") == "rejected"),
        "evidence_candidates": sum(1 for t in targets if t.get("vulnerability_evidence_status") == "candidate"),
        "evidence_confirmed": sum(1 for t in targets if t.get("vulnerability_evidence_status") == "confirmed"),
        "reconstructed": sum(1 for t in targets if t.get("reconstructed")),
        "compiled": sum(1 for t in targets if t.get("compiled")),
        "campaign_eligible": sum(1 for t in targets if t.get("campaign_eligible")),
        "fuzz_completed": sum(1 for t in targets if t.get("fuzz_completed")),
        "crash_found": sum(1 for t in targets if t.get("crash_found")),
        "sink_hit": sum(1 for t in targets if t.get("sink_observed")),
        "by_vulnerability_class": by_class,
    }


def summarize_campaign_phases(targets: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Aggregate per-contract phase outcomes without conflating rejection and failure."""
    summary: Dict[str, Dict[str, Any]] = {}
    total = len(targets)
    for phase_num in range(3, 8):
        key = str(phase_num)
        completed = sum(1 for target in targets if phase_num in target.get("completed_phases", []))
        failed = sum(
            1
            for target in targets
            if (target.get("campaign_phase_status") or {}).get(key) == "failed"
        )
        rejected = sum(
            1
            for target in targets
            if (target.get("campaign_phase_status") or {}).get(key) == "rejected"
        )
        summary[key] = {
            "attempted": completed + failed + rejected,
            "completed": completed,
            "failed": failed,
            "rejected": rejected,
            "all_targets_completed": bool(total) and completed == total,
        }
    return summary


def update_parent_campaign_phase_status(
    pipeline_state: Dict[str, Any], phase_summary: Dict[str, Dict[str, Any]]
) -> None:
    """Project per-contract results to legacy parent phase fields conservatively."""
    pipeline_state["completed_phases"] = [
        phase for phase in pipeline_state.get("completed_phases", []) if int(phase) < 3
    ]
    pipeline_state["failed_phases"] = [
        phase for phase in pipeline_state.get("failed_phases", []) if int(phase) < 3
    ]
    for phase_num in range(3, 8):
        result = phase_summary.get(str(phase_num), {})
        if result.get("all_targets_completed"):
            pipeline_state["completed_phases"].append(phase_num)
        elif result.get("attempted", 0):
            pipeline_state["failed_phases"].append(phase_num)


def apply_post_agent_gates(agent_id: str, pipeline_state: Dict[str, Any], state_path: Path) -> bool:
    """Apply semantic-contract evidence gates after relevant agent boundaries.

    Returns True when the pipeline should stop because the gate has no usable
    contract evidence to continue.
    """
    stop = False
    agent_result = pipeline_state.get("agent_outputs", {}).get(agent_id, {})
    output = agent_result.get("output", {}) if isinstance(agent_result, dict) else {}

    if agent_id in {"agent1_entry_identifier", "agent2_sink_identifier"}:
        outputs = pipeline_state.get("agent_outputs", {})
        if {"agent1_entry_identifier", "agent2_sink_identifier"} <= set(outputs):
            result = run_discovery_gate(pipeline_state)
            append_gate(pipeline_state, result)
            stop = result["status"] == "fail"

    elif agent_id == "agent3_call_graph_slicer":
        pipeline_state["semantic_contracts"] = build_contracts_from_state(pipeline_state)
        pipeline_state["original_spsc_summary"] = construct_original_spsc_artifacts(pipeline_state)
        if isinstance(output, dict):
            output["semantic_contract_ids"] = [
                str(contract.get("contract_id") or "")
                for contract in pipeline_state["semantic_contracts"]
            ]
            output["original_spsc_summary"] = pipeline_state.get("original_spsc_summary", {})
            output.pop("semantic_contracts", None)
        result = run_slicing_gate(pipeline_state)
        append_gate(pipeline_state, result)
        stop = result["status"] == "fail"

    elif agent_id == "agent35_semantic_analyst":
        if isinstance(output, dict):
            summary = merge_semantic_enrichments(pipeline_state, output)
            output["semantic_enrichment_summary"] = summary
            pipeline_state["semantic_enrichment_summary"] = summary
            pipeline_state["original_spsc_summary"] = construct_original_spsc_artifacts(pipeline_state)
            output["original_spsc_summary"] = pipeline_state.get("original_spsc_summary", {})

    elif agent_id == "agent4_decompiler":
        if isinstance(output, dict):
            if not any(
                isinstance(ref, dict) and ref.get("role") == "original"
                for contract in pipeline_state.get("semantic_contracts") or []
                if isinstance(contract, dict)
                for ref in contract.get("symbolic_path_contract_refs") or []
            ):
                pipeline_state["original_spsc_summary"] = construct_original_spsc_artifacts(pipeline_state)
            source_resolution = _resolve_reconstruction_source_files(pipeline_state, output)
            existing = list(source_resolution.get("source_files_resolved") or [])
            if existing:
                output["source_files"] = existing
            output["source_resolution"] = source_resolution
            construct_reconstructed_spsc_artifacts(pipeline_state, output)
            result = run_reconstruction_gate(pipeline_state, output)
            persist_symbolic_counterexamples(output, output_base=Path(pipeline_state.get("output_dir") or "."))
            update_contracts_from_reconstruction(pipeline_state, output)
            append_gate(pipeline_state, result)
            stop = result["status"] == "fail"

    elif agent_id == "agent45_state_modeler":
        if isinstance(output, dict):
            model = resolve_firmware_state_model(output, pipeline_state)
            if model:
                pipeline_state["firmware_state_model"] = model
            result = run_state_model_gate(output, pipeline_state)
            append_gate(pipeline_state, result)
            stop = result["status"] == "fail"

    elif agent_id == "agent5_fuzzer_generator":
        if isinstance(output, dict):
            result = run_harness_gate(output, pipeline_state)
            append_gate(pipeline_state, result)
            stop = result["status"] == "fail"

    elif agent_id == "agent6_compiler":
        if isinstance(output, dict):
            sync_contract_quality_from_output(pipeline_state, output, gate_status="compiled")
            result = run_compilation_gate(output, pipeline_state)
            append_gate(pipeline_state, result)
            stop = result["status"] == "fail"

    elif agent_id == "agent8_fuzzer_runner":
        if isinstance(output, dict):
            result = run_campaign_gate(output, pipeline_state)
            append_gate(pipeline_state, result)
            stop = result["status"] == "fail"

    state_path.write_text(json.dumps(pipeline_state, indent=2, ensure_ascii=False), encoding="utf-8")
    return stop


def rewind_state_for_phase(state: Dict[str, Any], pipeline: Dict[str, Any], start_phase: int) -> None:
    """Remove outputs and gates at/after start_phase before resuming."""
    agents_to_remove = set()
    gate_names_to_remove = set()
    phase_gate_names = {
        1: {"discovery"},
        2: {"slicing"},
        3: {"reconstruction"},
        4: {"state_model"},
        5: {"harness"},
        6: {"compilation"},
        7: {"campaign"},
    }
    for phase in pipeline.get("orchestration", {}).get("execution_order", []):
        phase_num = int(phase.get("phase", 0))
        if phase_num >= start_phase:
            agents_to_remove.update(phase.get("agents", []))
            gate_names_to_remove.update(phase_gate_names.get(phase_num, set()))

    outputs = state.setdefault("agent_outputs", {})
    for agent_id in agents_to_remove:
        outputs.pop(agent_id, None)

    state["completed_phases"] = [
        p for p in state.get("completed_phases", [])
        if int(p) < start_phase
    ]
    state["failed_phases"] = [
        p for p in state.get("failed_phases", [])
        if int(p) < start_phase
    ]
    state["evidence_gates"] = [
        gate for gate in state.get("evidence_gates", [])
        if gate.get("gate") not in gate_names_to_remove
    ]
    if start_phase <= 4:
        state.pop("firmware_state_model", None)
    summary = {"pass": 0, "warn": 0, "fail": 0}
    for gate in state.get("evidence_gates", []):
        status = gate.get("status", "fail")
        summary[status] = summary.get(status, 0) + 1
    state["gate_summary"] = summary


def sync_state_from_completed_agent_outputs(state: Dict[str, Any]) -> None:
    """Reapply selected-contract quality from completed outputs after resume."""
    outputs = state.get("agent_outputs") or {}
    agent4 = ((outputs.get("agent4_decompiler") or {}).get("output") or {})
    if isinstance(agent4, dict) and agent4:
        update_contracts_from_reconstruction(state, agent4)
    agent6 = ((outputs.get("agent6_compiler") or {}).get("output") or {})
    if isinstance(agent6, dict) and agent6:
        sync_contract_quality_from_output(state, agent6, gate_status="compiled")
    agent45 = ((outputs.get("agent45_state_modeler") or {}).get("output") or {})
    if isinstance(agent45, dict):
        model = resolve_firmware_state_model(agent45, state)
        if model:
            state["firmware_state_model"] = model


def sync_contract_quality_from_output(state: Dict[str, Any], output: Dict[str, Any], gate_status: str) -> None:
    selected = output.get("selected_contract") if isinstance(output.get("selected_contract"), dict) else {}
    selected_id = str(selected.get("contract_id") or output.get("selected_contract_id") or "")
    if not selected_id:
        return
    reconstruction_fidelity_class = str(output.get("fidelity") or selected.get("fidelity") or "")
    compile_fidelity = str(output.get("compile_fidelity") or "")
    campaign_eligible = bool(output.get("campaign_eligible", selected.get("campaign_eligible", False)))
    source_complete = bool(output.get("source_to_sink_complete", selected.get("source_to_sink_complete", False)))
    critical_stubs = output.get("critical_semantic_stubs", [])
    for contract in state.get("semantic_contracts") or []:
        if contract.get("contract_id") != selected_id:
            continue
        quality = contract.setdefault("quality", {})
        if reconstruction_fidelity_class:
            quality["fidelity"] = reconstruction_fidelity_class
        if compile_fidelity:
            quality["compile_fidelity"] = compile_fidelity
        quality["campaign_eligible"] = campaign_eligible
        quality["source_to_sink_complete"] = source_complete
        quality["gate_status"] = gate_status
        if isinstance(critical_stubs, list):
            quality["critical_semantic_stubs"] = critical_stubs
        reconstruction_fidelity = output.get("reconstruction_fidelity")
        if isinstance(reconstruction_fidelity, dict):
            quality["reconstruction_fidelity"] = reconstruction_fidelity
        if output.get("semantic_gap"):
            quality.setdefault("reasons", []).append("Compilation output retained semantic_gap=true.")


REDUNDANT_OUTPUT_FIELDS = {
    "agent35_semantic_analyst": {"semantic_contracts", "slices"},
    "agent4_decompiler": {"semantic_contracts", "selected_contract", "source_to_sink_contract"},
    "agent45_state_modeler": {
        "firmware_state_model",
        "semantic_contracts",
        "selected_contract",
        "source_to_sink_contract",
        "source_files",
        "entry_function",
    },
    "agent5_fuzzer_generator": {
        "semantic_contracts",
        "selected_contract",
        "source_to_sink_contract",
        "source_files",
        "firmware_state_model",
    },
    "agent6_compiler": {
        "semantic_contracts",
        "selected_contract",
        "source_to_sink_contract",
        "firmware_state_model",
    },
    "agent7_seed_generator": {"semantic_contracts", "firmware_state_model"},
    "agent8_fuzzer_runner": {"semantic_contracts", "selected_contract", "firmware_state_model"},
}


def compact_agent_output_record(
    agent_id: str, output: Dict[str, Any], input_data: Dict[str, Any]
) -> Dict[str, Any]:
    """Remove upstream pass-through payloads while retaining stable identities."""
    if not isinstance(output, dict):
        return output
    selected = output.get("selected_contract")
    if not isinstance(selected, dict):
        selected = input_data.get("selected_contract")
    contract_id = str((selected or {}).get("contract_id") or output.get("selected_contract_id") or "")
    if contract_id and agent_id in {
        "agent4_decompiler",
        "agent45_state_modeler",
        "agent5_fuzzer_generator",
        "agent6_compiler",
        "agent7_seed_generator",
        "agent8_fuzzer_runner",
    }:
        output.setdefault("contract_id", contract_id)
        if agent_id in {"agent4_decompiler", "agent6_compiler"}:
            output.setdefault("selected_contract_id", contract_id)
    for field in REDUNDANT_OUTPUT_FIELDS.get(agent_id, set()):
        output.pop(field, None)
    return output


def _normalize_agent6_output(output: Dict[str, Any], input_data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(output, dict):
        return output
    hook_status = str(output.get("hook_enforcement_status") or input_data.get("hook_enforcement_status") or "")
    if hook_status and "hook_enforcement_status" not in output:
        output["hook_enforcement_status"] = hook_status
    blockers: List[str] = []
    classes: List[str] = []
    for cls in input_data.get("vulnerability_classes") or []:
        if str(cls) not in classes:
            classes.append(str(cls))
    selected = input_data.get("selected_contract") if isinstance(input_data.get("selected_contract"), dict) else {}
    sink_obj = selected.get("sink") if isinstance(selected.get("sink"), dict) else {}
    for cls in sink_obj.get("vulnerability_classes") or []:
        if str(cls) not in classes:
            classes.append(str(cls))
    hook_report: Dict[str, Any] = {}
    hook_report_raw = output.get("hook_rewrite_report") or input_data.get("hook_rewrite_report")
    if hook_report_raw:
        try:
            hook_report_path = Path(str(hook_report_raw)).expanduser()
            if hook_report_path.exists() and hook_report_path.is_file():
                parsed = json.loads(hook_report_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    hook_report = parsed
        except (OSError, json.JSONDecodeError):
            hook_report = {}
    if hook_report.get("required_replacements") or hook_report.get("effective_sink"):
        classes.append("command_injection" if "system" in (hook_report.get("required_replacements") or {}) else "")
    classes = [cls for cls in dict.fromkeys(classes) if cls]
    hard_hook_relevant = _hard_hook_required(classes) or bool(
        hook_report.get("required_replacements")
        or hook_report.get("missing_required_rewrites")
        or hook_report.get("direct_sink_calls_remaining")
    )
    if hook_status == "failed" or (hard_hook_relevant and hook_status != "success"):
        blockers.append("hook_enforcement_failed")
    if output.get("compile_accuracy_status") == "debug_only_semantic_gap":
        blockers.append("debug_only_semantic_gap")
    fidelity = output.get("reconstruction_fidelity")
    if isinstance(fidelity, dict) and (fidelity.get("status") == "failed" or fidelity.get("violations")):
        blockers.append("reconstruction_fidelity_failed")
    if blockers:
        output["compile_accuracy_status"] = "debug_only_semantic_gap"
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        output["campaign_block_reason"] = ",".join(dict.fromkeys(blockers))
    return output


def _classify_agent6_runtime_smoke_owner(stderr_tail: str, input_data: Dict[str, Any]) -> str:
    text = str(stderr_tail or "")
    for raw in input_data.get("source_files") or []:
        path = Path(str(raw))
        name = path.name
        stem = path.stem
        if (name and name in text) or (stem and re.search(rf"\bin\s+{re.escape(stem)}\b", text)):
            return "agent4_decompiler"
    driver = str(input_data.get("fuzzer_driver") or "")
    if driver and Path(driver).name and Path(driver).name in text:
        return "agent5_fuzzer_generator"
    if "LLVMFuzzerTestOneInput" in text or "_fuzzer.c" in text or "sentinel_init" in text:
        return "agent5_fuzzer_generator"
    return "agent6_compiler"


def _run_agent6_runtime_smoke_check(
    output: Dict[str, Any], input_data: Dict[str, Any], agent_dir: Path
) -> Dict[str, Any]:
    """Run a single benign libFuzzer testcase to catch startup artifacts.

    Syntax/link success is insufficient for reconstructed firmware harnesses:
    malformed global-state shims can crash before fuzzing reaches any sink.
    This smoke check is intentionally small and non-vulnerability-signaling.
    """
    report: Dict[str, Any] = {
        "status": "skipped",
        "reason": "",
    }
    if not isinstance(output, dict) or output.get("status") != "success":
        report["reason"] = "agent6 output status is not success"
        return report
    binary_raw = str(output.get("binary_path") or "").strip()
    if not binary_raw:
        report["reason"] = "missing binary_path"
        return report
    binary = Path(binary_raw).expanduser()
    if not binary.exists() or not binary.is_file():
        report["reason"] = "binary_path does not exist"
        return report

    smoke_dir = agent_dir / "runtime_smoke"
    corpus_dir = smoke_dir / "corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    seed_path = corpus_dir / "benign_seed.bin"
    # Empty env block followed by a harmless stdin body. This is parseable by
    # env_block_then_stdin harnesses and benign for stdin-only harnesses.
    seed_path.write_bytes(b"\x00\x00firmfuzz_smoke=1")
    sink_report = smoke_dir / "sink_report.jsonl"
    if sink_report.exists():
        try:
            sink_report.unlink()
        except OSError:
            pass

    cmd = [str(binary), "-runs=1", "-max_len=4096", str(corpus_dir)]
    env = os.environ.copy()
    env["FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK"] = "0"
    env["FIRMFUZZ_SINK_REPORT"] = str(sink_report)
    env["ASAN_OPTIONS"] = ":".join(
        filter(
            None,
            [
                env.get("ASAN_OPTIONS", ""),
                "detect_leaks=0",
                "abort_on_error=1",
                "symbolize=1",
            ],
        )
    )
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="backslashreplace",
            timeout=20,
            env=env,
        )
        stdout_tail = (result.stdout or "")[-4000:]
        stderr_tail = (result.stderr or "")[-8000:]
        report = {
            "status": "pass" if result.returncode == 0 else "failed",
            "returncode": result.returncode,
            "command": cmd,
            "seed_path": str(seed_path),
            "sink_report": str(sink_report),
            "stdout_tail": stdout_tail,
            "stderr_tail": stderr_tail,
        }
        if result.returncode != 0:
            owner = _classify_agent6_runtime_smoke_owner(stderr_tail, input_data)
            report["owner_agent"] = owner
            report["failure_kind"] = "runtime_startup_artifact"
    except subprocess.TimeoutExpired as exc:
        stderr_tail = str(getattr(exc, "stderr", "") or "")[-8000:]
        report = {
            "status": "failed",
            "returncode": None,
            "command": cmd,
            "seed_path": str(seed_path),
            "sink_report": str(sink_report),
            "stdout_tail": str(getattr(exc, "stdout", "") or "")[-4000:],
            "stderr_tail": stderr_tail,
            "owner_agent": _classify_agent6_runtime_smoke_owner(stderr_tail, input_data),
            "failure_kind": "runtime_smoke_timeout",
            "reason": "runtime smoke timed out",
        }
    report_path = smoke_dir / "runtime_smoke_check.json"
    report["report_path"] = str(report_path)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def finalize_agent_output_record(
    agent_id: str,
    output: Dict[str, Any],
    input_data: Dict[str, Any],
    agent_dir: Path,
) -> Dict[str, Any]:
    def resolve_agent5_output_path(raw_path: Any) -> str:
        text = str(raw_path or "").strip()
        if not text:
            return ""
        path = Path(text).expanduser()
        if path.is_absolute():
            return str(path)
        output_dir = Path(str(input_data.get("output_dir") or agent_dir)).expanduser()
        candidates = [
            output_dir / path,
            agent_dir / path,
            agent_dir.parent / path,
            PROJECT_ROOT / path,
        ]
        for candidate in candidates:
            if candidate.exists():
                return str(candidate.resolve())
        return str((output_dir / path).resolve())

    if agent_id == "agent4_decompiler" and isinstance(output, dict):
        output.setdefault("reconstruction_source_refs", input_data.get("decompile_files") or [])
        output.setdefault(
            "reconstruction_control_flow_evidence",
            input_data.get("reconstruction_control_flow_evidence") or {},
        )
        output.setdefault(
            "reconstruction_semantic_evidence",
            input_data.get("reconstruction_semantic_evidence") or {},
        )
        output.setdefault(
            "call_argument_count_evidence",
            input_data.get("call_argument_count_evidence") or {},
        )
    if agent_id == "agent5_fuzzer_generator":
        if isinstance(output, dict) and output.get("fuzzer_driver"):
            output["fuzzer_driver"] = resolve_agent5_output_path(output.get("fuzzer_driver"))
        output = enforce_sink_hooks_on_sources(output, input_data, agent_dir)
        output = enforce_fixed_buffer_env_shim(output, input_data, agent_dir)
        output = enforce_filesystem_sandbox_on_driver(output, input_data, agent_dir)
        if isinstance(output, dict) and output.get("fuzzer_driver"):
            output["harness_seed_abi"] = infer_harness_seed_abi(output, input_data, agent_dir)
    if agent_id == "agent6_compiler":
        smoke = _run_agent6_runtime_smoke_check(output, input_data, agent_dir)
        output["runtime_smoke_check"] = smoke
        if smoke.get("status") == "failed":
            owner = str(smoke.get("owner_agent") or "agent6_compiler")
            output["compile_accuracy_status"] = "debug_only_semantic_gap"
            output["campaign_eligible"] = False
            output["semantic_gap"] = True
            existing_reason = str(output.get("campaign_block_reason") or "")
            reasons = [item for item in existing_reason.split(",") if item]
            reasons.append("runtime_smoke_failed")
            output["campaign_block_reason"] = ",".join(dict.fromkeys(reasons))
            if owner != "agent6_compiler":
                output["required_upstream_agent"] = owner
        output = _normalize_agent6_output(output, input_data)
    return compact_agent_output_record(agent_id, output, input_data)


def _agent4_repair_config() -> Tuple[int, int]:
    defaults = load_pipeline_config().get("defaults", {})
    attempts = max(
        0,
        _config_int(
            "PIPELINE",
            "AGENT4_MAX_REPAIR_ATTEMPTS",
            int(defaults.get("agent4_max_repair_attempts", 2)),
        ),
    )
    timeout_seconds = max(
        1,
        _config_int(
            "PIPELINE",
            "AGENT4_REPAIR_TIMEOUT_SECONDS",
            int(defaults.get("agent4_repair_timeout_seconds", 300)),
        ),
    )
    return attempts, timeout_seconds


AGENT4_VALIDATOR_STATUS = {"pass", "fail", "warn"}
AGENT4_VALIDATOR_FIDELITY = {
    "real_no_stubs",
    "real_with_dependency_stubs",
    "real_with_campaign_warnings",
    "semantic_gap_target",
    "failed",
}


AGENT4_VALIDATOR_OUTPUT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": [
        "status",
        "summary",
        "rule_results",
        "violations",
        "repair_hints",
        "semantic_equivalence_notes",
        "source_to_sink_complete",
        "campaign_eligible",
        "semantic_gap",
        "semantic_gap_kind",
        "fidelity",
        "critical_semantic_stubs",
    ],
    "properties": {
        "status": {"type": "string", "enum": ["pass", "fail", "warn"]},
        "summary": {"type": "string"},
        "rule_results": {"type": "array", "items": {"type": "object"}},
        "violations": {"type": "array", "items": {"type": "string"}},
        "repair_hints": {"type": "array", "items": {"type": "string"}},
        "semantic_equivalence_notes": {"type": "array", "items": {"type": "string"}},
        "source_to_sink_complete": {"type": "boolean"},
        "campaign_eligible": {"type": "boolean"},
        "semantic_gap": {"type": "boolean"},
        "semantic_gap_kind": {
            "type": "string",
            "enum": ["none", "non_blocking_dependency_gap", "campaign_blocking_semantic_gap"],
        },
        "critical_semantic_stubs": {"type": "array", "items": {"type": "string"}},
        "fidelity": {
            "type": "string",
            "enum": [
                "real_no_stubs",
                "real_with_dependency_stubs",
                "real_with_campaign_warnings",
                "semantic_gap_target",
                "failed",
            ],
        },
    },
}


AGENT4_VALIDATOR_SYSTEM_PROMPT = """You are a strict reconstruction validator for FirmFuzz Agent4.

You validate Agent4's reconstructed C source against the selected source-to-sink contract. You are not a pipeline agent and must not edit files or use tools. Read only the structured input and return JSON.

Evaluate these rules:
1. source_files: Agent4 must provide enough source file information for the generated reconstruction to be inspected. If files are missing or unreadable, fail unless the provided source text still proves the reconstruction.
2. syntax_usability: the generated source must be obviously usable C. Reject undefined labels, visibly broken syntax, missing required function bodies, unresolved decompiler-only ABI types, or prototype-only path functions.
3. control_flow: preserve decompiler control-flow/label/goto semantics, or explain a clear structured-equivalent replacement. Shared error/cleanup labels may be inlined only when assignments, calls, branch outcomes, cleanup/resource lifetime, and successor control flow are equivalent.
4. varargs_dataflow: for variadic/format wrappers that build a command or other dangerous sink argument, source-derived values must be passed into final command construction. Merely reaching the wrapper is not enough.
5. argument_count: reconstructed callsites must satisfy caller/callee/assembly argument-count evidence. If the decompiler likely dropped ABI/register-carried arguments and they are not recovered, fail.
6. parity: key callsites, string literals, source reads, state updates, parser/auth/dispatch checks, global storage shape, cleanup/list state, and source-to-sink dataflow from the original decompile must be preserved or justified as irrelevant.
7. eligibility: campaign_eligible may be true only when fuzz-controlled source reaches the vulnerability-relevant sink argument, critical semantic stubs are absent from the campaign path, and no unresolved semantic gap remains.

Do not approve constant sink arguments as command-injection evidence. Do not approve fake-success helpers, missing source influence, unresolved varargs, unresolved argument count, or hidden semantic stubs just to advance the campaign.

Read global_storage_shape_evidence when present. If it reports pointer_global_self_address_struct_sentinel_risk, inspect the generated source carefully: a global declared as void*/pointer/scalar and initialized to &itself only has pointer-sized storage. If list cleanup or parser code can treat &global as a full struct sentinel and write fields such as prev/name/value at nonzero offsets, this is not a benign C typing issue; it is a campaign-blocking reconstruction semantic gap that will create a harness/runtime artifact. Pass only if the generated source provides real backing storage for the sentinel/list object or otherwise proves those nonzero-offset sentinel writes cannot occur.

Read generated_vararg_parity_evidence when present. If it reports generated_vararg_placeholder_under_supplied, the generated C can execute a variadic format wrapper with fewer runtime arguments than one of the possible format strings requires. Do not classify that as a non-blocking dependency gap: it can make vsnprintf read a missing vararg and create a reconstruction/harness artifact. Pass only if Agent4 either supplies enough runtime arguments for every executable format string candidate or explicitly makes the affected path campaign-ineligible with semantic_gap=true.

Agent4 is only a code generator. Ignore any Agent4 self-reported fidelity, semantic_gap, campaign_eligible, source_to_sink_complete, critical_semantic_stubs, or reconstruction_fidelity fields. Derive your final quality fields only from generated source, compiler evidence, and reconstruction evidence.

Return status "pass" only when the reconstruction satisfies the seven semantic rules. If you find a blocking issue, return status "fail" and put the issue in violations. Do not return status "warn" for issues that require Agent4 repair. Non-blocking observations belong in semantic_equivalence_notes or rule_results.findings with status "pass".

Your final fields must be internally consistent:
- campaign_eligible=true requires source_to_sink_complete=true.
- campaign_eligible=true requires semantic_gap=false, unless semantic_gap_kind is exactly "non_blocking_dependency_gap".
- campaign_eligible=true requires critical_semantic_stubs=[].
- semantic_gap=false requires semantic_gap_kind="none".
- If any rule_result has status "fail", final status must be "fail".
- If you cannot prove these invariants, set campaign_eligible=false and explain why.
"""


def _agent4_validator_config(base_config: Dict[str, Any]) -> Dict[str, Any]:
    base_llm = base_config.get("llm") if isinstance(base_config.get("llm"), dict) else {}
    return {
        "agent_id": "agent4_llm_validator",
        "name": "Agent4LLMValidator",
        "llm": {
            "required": True,
            "model_hint": base_llm.get("model_hint", "claude-sonnet-4-6"),
            "max_tokens": 12000,
            "temperature": 0,
        },
        "system_prompt": AGENT4_VALIDATOR_SYSTEM_PROMPT,
        "input_schema": {"type": "object"},
        "prompt_output_contract": AGENT4_VALIDATOR_OUTPUT_SCHEMA,
        "output_schema": AGENT4_VALIDATOR_OUTPUT_SCHEMA,
    }


def _read_text_for_agent4_validator(path: Path, max_chars: int) -> Tuple[str, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        return "", str(exc)
    if len(text) > max_chars:
        return text[:max_chars] + "\n/* ... truncated for validator prompt ... */\n", ""
    return text, ""


def _collect_agent4_global_storage_shape_evidence(
    generated_sources: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Collect compact evidence for global storage-shape mismatches.

    This is context for the Agent4 LLM evaluator, not a standalone Agent4
    semantic gate.  The common failure mode is a pointer/scalar global such as
    ``void *off_433120`` being used as the address of a full list-sentinel
    struct.  The code compiles, but ASan reports a global-buffer-overflow when
    target cleanup writes sentinel->prev or similar fields at ``&off_433120+8``.
    """
    pointer_globals: Dict[str, Dict[str, Any]] = {}
    scalar_self_address_globals: Dict[str, Dict[str, Any]] = {}
    struct_address_casts: List[Dict[str, Any]] = []
    pointer_array_offset_uses: List[Dict[str, Any]] = []
    linked_list_member_writes: List[Dict[str, Any]] = []

    pointer_decl_re = re.compile(
        r"(?m)^\s*(?:extern\s+|static\s+)?(?:const\s+)?"
        r"(?P<type>void|char|unsigned\s+char|int|unsigned\s+int|long|unsigned\s+long|"
        r"size_t|uintptr_t|struct\s+[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*)"
        r"\s*\*\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*[^;]*)?;"
    )
    scalar_self_decl_re = re.compile(
        r"(?m)^\s*(?:extern\s+|static\s+)?(?:const\s+)?"
        r"(?P<type>void|char|unsigned\s+char|int|unsigned\s+int|long|unsigned\s+long|"
        r"size_t|uintptr_t|[A-Za-z_][A-Za-z0-9_]*)"
        r"\s*\*\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*\([^;]*\)\s*&\s*(?P=name)\s*;"
    )
    struct_address_cast_re = re.compile(
        r"\(\s*struct\s+(?P<struct>[A-Za-z_][A-Za-z0-9_]*)\s*\*\s*\)\s*&\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"
    )
    pointer_array_offset_re = re.compile(
        r"\*\s*\(\s*struct\s+(?P<struct>[A-Za-z_][A-Za-z0-9_]*)\s*\*\s*\*\s*\)\s*"
        r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\+\s*(?P<offset>[1-9][0-9]*)"
    )
    member_write_re = re.compile(r"\b(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*->\s*(?P<field>next|prev|name|value)\s*=")

    for source in generated_sources or []:
        path = str(source.get("path") or "")
        text = str(source.get("text") or "")
        if not text:
            continue
        masked = _mask_c_comments_and_strings(text)
        for match in pointer_decl_re.finditer(masked):
            name = match.group("name")
            pointer_globals.setdefault(
                name,
                {
                    "name": name,
                    "declared_type": match.group("type").strip() + " *",
                    "path": path,
                    "line": masked.count("\n", 0, match.start()) + 1,
                },
            )
        for match in scalar_self_decl_re.finditer(masked):
            name = match.group("name")
            scalar_self_address_globals[name] = {
                "name": name,
                "declared_type": match.group("type").strip() + " *",
                "path": path,
                "line": masked.count("\n", 0, match.start()) + 1,
                "pattern": f"{name}= &{name}",
            }
        for match in struct_address_cast_re.finditer(masked):
            struct_address_casts.append(
                {
                    "global": match.group("name"),
                    "struct": match.group("struct"),
                    "path": path,
                    "line": masked.count("\n", 0, match.start()) + 1,
                }
            )
        for match in pointer_array_offset_re.finditer(masked):
            pointer_array_offset_uses.append(
                {
                    "global": match.group("name"),
                    "struct": match.group("struct"),
                    "offset": int(match.group("offset")),
                    "path": path,
                    "line": masked.count("\n", 0, match.start()) + 1,
                }
            )
        for match in member_write_re.finditer(masked):
            linked_list_member_writes.append(
                {
                    "variable": match.group("var"),
                    "field": match.group("field"),
                    "path": path,
                    "line": masked.count("\n", 0, match.start()) + 1,
                }
            )

    risks: List[Dict[str, Any]] = []
    for name, decl in pointer_globals.items():
        casts = [item for item in struct_address_casts if item.get("global") == name]
        offsets = [item for item in pointer_array_offset_uses if item.get("global") == name]
        if not casts:
            continue
        if name in scalar_self_address_globals or offsets or linked_list_member_writes:
            risks.append(
                {
                    "kind": "pointer_global_self_address_struct_sentinel_risk",
                    "global": name,
                    "declaration": decl,
                    "self_address_initializer": scalar_self_address_globals.get(name),
                    "struct_address_casts": casts[:8],
                    "pointer_array_offset_uses": offsets[:8],
                    "member_writes_nearby": linked_list_member_writes[:16],
                    "validator_instruction": (
                        "Verify that the global has real backing storage for every struct field written through "
                        f"the sentinel address. A {decl.get('declared_type')} object only provides pointer-sized "
                        "storage; if cleanup/list code can write sentinel->prev/name/value at &global+offset, "
                        "this is a campaign-blocking reconstruction semantic gap."
                    ),
                }
            )

    return {
        "version": 1,
        "pointer_globals": list(pointer_globals.values())[:32],
        "struct_address_casts": struct_address_casts[:32],
        "pointer_array_offset_uses": pointer_array_offset_uses[:32],
        "linked_list_member_writes": linked_list_member_writes[:32],
        "risks": risks[:16],
    }


def _collect_agent4_generated_vararg_parity_evidence(
    generated_sources: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Check generated source for executable vararg format under-supply.

    This differs from call_argument_count_evidence, which is collected from the
    original decompile.  Here we inspect Agent4's generated C.  If Agent4 keeps a
    call like ``lxmldbc_system(v6, a, b, c, d)`` while ``v6`` may hold a format
    string with five ``%`` conversions, the generated code can read a missing
    vararg and crash before any meaningful vulnerability signal.
    """
    texts = [source for source in generated_sources or [] if str(source.get("text") or "")]
    variadic_functions: set[str] = set()
    for source in texts:
        text = str(source.get("text") or "")
        masked = _mask_c_comments_and_strings(text)
        for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\.\.\.[^)]*\)\s*\{", masked):
            variadic_functions.add(match.group(1))
        if "va_start" in masked:
            for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{", masked):
                start = match.end()
                end = masked.find("\n}", start)
                body = masked[start:end if end >= 0 else min(len(masked), start + 2000)]
                if "va_start" in body:
                    variadic_functions.add(match.group(1))

    function_findings: List[Dict[str, Any]] = [
        {"function": name, "reason": "variadic_signature_or_va_start"} for name in sorted(variadic_functions)
    ]
    callsite_findings: List[Dict[str, Any]] = []
    risks: List[Dict[str, Any]] = []
    if not variadic_functions:
        return {"version": 1, "variadic_functions": [], "callsite_findings": [], "risks": []}

    literal_assignment_re = re.compile(
        r'\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*%(?:[^"\\]|\\.)*)"\s*;'
    )
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;\n]*)\)\s*;")
    for source in texts:
        path = str(source.get("path") or "")
        text = str(source.get("text") or "")
        masked = _mask_c_comments_and_strings(text)
        assignments: Dict[str, List[Dict[str, Any]]] = {}
        for match in literal_assignment_re.finditer(text):
            var = match.group(1)
            fmt = match.group(2)
            assignments.setdefault(var, []).append(
                {
                    "format_string": fmt,
                    "placeholder_count": _printf_placeholder_count(fmt),
                    "line": text.count("\n", 0, match.start()) + 1,
                }
            )
        for match in call_re.finditer(text):
            callee = match.group(1)
            if callee not in variadic_functions:
                continue
            args = _split_c_call_args(match.group(2))
            if not args:
                continue
            format_arg = args[0].strip()
            candidates: List[Dict[str, Any]] = []
            if format_arg in assignments:
                candidates = assignments[format_arg]
            elif len(format_arg) >= 2 and format_arg[0] == '"' and format_arg[-1] == '"':
                fmt = format_arg[1:-1]
                candidates = [{"format_string": fmt, "placeholder_count": _printf_placeholder_count(fmt), "line": 0}]
            if not candidates:
                continue
            max_placeholders = max(int(item.get("placeholder_count") or 0) for item in candidates)
            visible_varargs = max(0, len(args) - 1)
            finding = {
                "callee": callee,
                "call": match.group(0),
                "path": path,
                "line": text.count("\n", 0, match.start()) + 1,
                "format_argument": format_arg,
                "visible_arg_count": len(args),
                "visible_vararg_count": visible_varargs,
                "max_format_placeholder_count": max_placeholders,
                "format_candidates": candidates[:8],
            }
            callsite_findings.append(finding)
            if max_placeholders > visible_varargs:
                risks.append(
                    {
                        "kind": "generated_vararg_placeholder_under_supplied",
                        **finding,
                        "missing_vararg_count": max_placeholders - visible_varargs,
                        "validator_instruction": (
                            "Generated source can execute a variadic format call with fewer supplied varargs "
                            "than the format string may require. Repair by recovering/passing enough arguments, "
                            "adding an explicit safe placeholder for non-security-critical unknown arguments, "
                            "or marking the path as a campaign-blocking semantic gap."
                        ),
                    }
                )

    return {
        "version": 1,
        "variadic_functions": function_findings[:16],
        "callsite_findings": callsite_findings[:32],
        "risks": risks[:16],
    }


def _agent4_output_validation_view(output: Dict[str, Any]) -> Dict[str, Any]:
    keep = {
        "status",
        "source_files",
        "entry_function",
        "selected_contract_id",
        "output_dir",
        "agent4_self_report_ignored",
        "raw_output_parse_status",
        "raw_output_json_recovered",
        "raw_output_had_non_json_text",
        "json_recovery_method",
        "raw_output_schema_invalid",
        "schema_validation_errors",
        "recovered_from_artifact",
        "error",
    }
    return {key: copy.deepcopy(output.get(key)) for key in keep if key in output}


def _build_agent4_validation_input(
    input_data: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    output: Dict[str, Any],
) -> Dict[str, Any]:
    max_source_chars = _config_int("PIPELINE", "AGENT4_VALIDATOR_MAX_SOURCE_CHARS", 20000)
    max_decompile_chars = _config_int("PIPELINE", "AGENT4_VALIDATOR_MAX_DECOMPILE_CHARS", 16000)
    source_resolution = _resolve_reconstruction_source_files(pipeline_state, output)
    generated_sources: List[Dict[str, Any]] = []
    source_read_errors: List[Dict[str, Any]] = []

    for raw_path in source_resolution.get("source_files_resolved") or []:
        path = Path(str(raw_path))
        text, error = _read_text_for_agent4_validator(path, max_source_chars)
        if error:
            source_read_errors.append({"path": str(path), "error": error})
            continue
        generated_sources.append({"path": str(path), "text": text})
    for raw in source_resolution.get("source_files_missing") or []:
        source_read_errors.append({"path": str(raw), "error": "source file was not resolved"})
    for item in source_resolution.get("source_files_ambiguous") or []:
        source_read_errors.append({"path": str(item.get("source_file") or ""), "error": "ambiguous source file"})

    decompile_snippets: List[Dict[str, Any]] = []
    for item in input_data.get("decompile_files") or []:
        if not isinstance(item, dict):
            continue
        path = Path(str(item.get("path") or "")).expanduser()
        record = {
            "function": item.get("function", ""),
            "addr": item.get("addr", ""),
            "role": item.get("role", ""),
            "path": str(path),
        }
        if path.exists() and path.is_file():
            text, error = _read_text_for_agent4_validator(path, max_decompile_chars)
            if error:
                record["read_error"] = error
            else:
                record["text"] = text
        else:
            record["read_error"] = "decompile file does not exist"
        decompile_snippets.append(record)

    return {
        "version": 1,
        "validator_kind": "agent4_llm_validator_subcall",
        "selected_contract": copy.deepcopy(input_data.get("selected_contract") or {}),
        "agent4_output": _agent4_output_validation_view(output),
        "declared_source_files": list(output.get("source_files") or []),
        "source_resolution": source_resolution,
        "generated_sources": generated_sources,
        "global_storage_shape_evidence": _collect_agent4_global_storage_shape_evidence(generated_sources),
        "generated_vararg_parity_evidence": _collect_agent4_generated_vararg_parity_evidence(generated_sources),
        "source_read_errors": source_read_errors,
        "decompile_files": copy.deepcopy(input_data.get("decompile_files") or []),
        "decompile_snippets": decompile_snippets,
        "reconstruction_control_flow_evidence": copy.deepcopy(
            input_data.get("reconstruction_control_flow_evidence")
            or output.get("reconstruction_control_flow_evidence")
            or {}
        ),
        "reconstruction_semantic_evidence": copy.deepcopy(
            input_data.get("reconstruction_semantic_evidence")
            or output.get("reconstruction_semantic_evidence")
            or {}
        ),
        "call_argument_count_evidence": copy.deepcopy(
            input_data.get("call_argument_count_evidence")
            or output.get("call_argument_count_evidence")
            or {}
        ),
    }


def _normalize_agent4_llm_validation(
    parsed: Dict[str, Any],
    success: bool = True,
    error: str = "",
) -> Dict[str, Any]:
    if not success or not isinstance(parsed, dict):
        return {
            "status": "fail",
            "summary": error or "Agent4 LLM validator failed to return valid JSON.",
            "rule_results": [],
            "violations": ["llm_validator_failed"],
            "repair_hints": ["Return valid validator JSON and address the reported reconstruction issues."],
            "semantic_equivalence_notes": [],
            "source_to_sink_complete": False,
            "campaign_eligible": False,
            "semantic_gap": True,
            "fidelity": "semantic_gap_target",
        }

    status = str(parsed.get("status") or "").strip().lower()
    if status not in AGENT4_VALIDATOR_STATUS:
        status = "fail"
    violations = [str(item) for item in parsed.get("violations") or [] if str(item).strip()]
    if status == "fail" and not violations:
        violations = ["llm_validation_failed"]
    fidelity = str(parsed.get("fidelity") or "").strip()
    if fidelity not in AGENT4_VALIDATOR_FIDELITY:
        fidelity = "semantic_gap_target" if status != "pass" else "real_with_campaign_warnings"
    critical_semantic_stubs = [str(item) for item in parsed.get("critical_semantic_stubs") or [] if str(item).strip()]
    semantic_gap_kind = str(parsed.get("semantic_gap_kind") or "").strip()
    if semantic_gap_kind not in {"none", "non_blocking_dependency_gap", "campaign_blocking_semantic_gap"}:
        semantic_gap_kind = "campaign_blocking_semantic_gap" if parsed.get("semantic_gap") else "none"
    source_to_sink_complete = bool(parsed.get("source_to_sink_complete")) and status != "fail"
    semantic_gap = (
        bool(parsed.get("semantic_gap"))
        or status == "fail"
        or not source_to_sink_complete
        or fidelity in {"semantic_gap_target", "failed"}
    )
    if not semantic_gap:
        semantic_gap_kind = "none"
    elif semantic_gap_kind == "none":
        semantic_gap_kind = "campaign_blocking_semantic_gap"
    campaign_eligible = bool(parsed.get("campaign_eligible")) and status == "pass"
    inconsistent: List[str] = []
    if campaign_eligible and not source_to_sink_complete:
        inconsistent.append("campaign_eligible_true_requires_source_to_sink_complete_true")
    if campaign_eligible and semantic_gap and semantic_gap_kind != "non_blocking_dependency_gap":
        inconsistent.append("campaign_eligible_true_requires_no_campaign_blocking_semantic_gap")
    if campaign_eligible and critical_semantic_stubs:
        inconsistent.append("campaign_eligible_true_requires_no_critical_semantic_stubs")
    if status == "pass" and not source_to_sink_complete:
        inconsistent.append("status_pass_requires_source_to_sink_complete_true")
    if status == "pass" and semantic_gap and semantic_gap_kind != "non_blocking_dependency_gap":
        inconsistent.append("status_pass_requires_no_campaign_blocking_semantic_gap")
    if status == "pass" and critical_semantic_stubs:
        inconsistent.append("status_pass_requires_no_critical_semantic_stubs")
    for rule in parsed.get("rule_results") or []:
        if isinstance(rule, dict) and str(rule.get("status") or "").strip().lower() == "fail" and status == "pass":
            inconsistent.append("status_pass_conflicts_with_failed_rule_result")
            break
    if inconsistent:
        violations.extend([f"evaluator_inconsistent_fields:{item}" for item in inconsistent])
        campaign_eligible = False
        if status == "pass":
            status = "fail"
        semantic_gap = True
        if semantic_gap_kind == "none":
            semantic_gap_kind = "campaign_blocking_semantic_gap"
    if not campaign_eligible and fidelity == "real_no_stubs":
        fidelity = "real_with_campaign_warnings" if status == "pass" else "semantic_gap_target"
    if status == "fail":
        campaign_eligible = False
        source_to_sink_complete = False
        semantic_gap = True
        if fidelity != "failed":
            fidelity = "semantic_gap_target"
    return {
        "status": status,
        "summary": str(parsed.get("summary") or ""),
        "rule_results": list(parsed.get("rule_results") or []),
        "violations": violations,
        "repair_hints": [str(item) for item in parsed.get("repair_hints") or [] if str(item).strip()],
        "semantic_equivalence_notes": [
            str(item) for item in parsed.get("semantic_equivalence_notes") or [] if str(item).strip()
        ],
        "source_to_sink_complete": source_to_sink_complete,
        "campaign_eligible": campaign_eligible,
        "semantic_gap": semantic_gap,
        "semantic_gap_kind": semantic_gap_kind,
        "critical_semantic_stubs": critical_semantic_stubs,
        "fidelity": fidelity,
    }


def _apply_agent4_global_storage_shape_consistency(
    validation: Dict[str, Any],
    validation_input: Dict[str, Any],
) -> Dict[str, Any]:
    """Fail closed when generated globals cannot back their struct uses.

    The LLM evaluator gets this evidence, but the runner remains the consistency
    authority.  If deterministic source evidence still says a pointer-sized
    global is being used as a full struct/list sentinel, a pass verdict is
    internally unsafe and must be fed back to Agent4.
    """
    evidence = validation_input.get("global_storage_shape_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    risks = [item for item in evidence.get("risks") or [] if isinstance(item, dict)]
    validation["global_storage_shape_evidence"] = evidence
    if not risks:
        return validation

    globals_text = ", ".join(str(item.get("global") or "") for item in risks[:5] if item.get("global"))
    violation = "global_storage_shape_unresolved" + (f":{globals_text}" if globals_text else "")
    violations = list(validation.get("violations") or [])
    if violation not in violations:
        violations.append(violation)
    validation["violations"] = violations
    hints = list(validation.get("repair_hints") or [])
    hints.append(
        "Fix global storage shape: do not model a self-address linked-list sentinel as a pointer-sized global. "
        "Provide real backing storage large enough for next/prev/key/value fields, or keep campaign_eligible=false "
        "with semantic_gap=true if faithful storage cannot be recovered."
    )
    validation["repair_hints"] = list(dict.fromkeys(str(item) for item in hints if str(item).strip()))
    rule_results = list(validation.get("rule_results") or [])
    rule_results.append(
        {
            "rule": "parity",
            "status": "fail",
            "findings": [
                f"Global storage shape risk remains for {globals_text or 'a pointer global'}; "
                "pointer-sized storage is insufficient for struct/list sentinel field writes."
            ],
        }
    )
    validation["rule_results"] = rule_results
    validation["status"] = "fail"
    validation["campaign_eligible"] = False
    validation["semantic_gap"] = True
    validation["semantic_gap_kind"] = "campaign_blocking_semantic_gap"
    validation["fidelity"] = "semantic_gap_target"
    validation["summary"] = (
        (str(validation.get("summary") or "") + " ").strip()
        + "Runner consistency rejected the reconstruction because global storage shape evidence remains unresolved."
    ).strip()
    return validation


def _apply_agent4_generated_vararg_parity_consistency(
    validation: Dict[str, Any],
    validation_input: Dict[str, Any],
) -> Dict[str, Any]:
    """Fail closed when generated C under-supplies executable varargs."""
    evidence = validation_input.get("generated_vararg_parity_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    risks = [item for item in evidence.get("risks") or [] if isinstance(item, dict)]
    validation["generated_vararg_parity_evidence"] = evidence
    if not risks:
        return validation

    callees_text = ", ".join(str(item.get("callee") or "") for item in risks[:5] if item.get("callee"))
    violation = "generated_vararg_parity_unresolved" + (f":{callees_text}" if callees_text else "")
    violations = list(validation.get("violations") or [])
    if violation not in violations:
        violations.append(violation)
    validation["violations"] = violations
    hints = list(validation.get("repair_hints") or [])
    hints.append(
        "Fix generated variadic callsites: every executable format string candidate must have at least as many "
        "runtime varargs as printf-style placeholders. Recover and pass the missing source argument if possible; "
        "otherwise pass an explicit safe placeholder for a non-security-critical unknown argument or mark the "
        "affected path campaign-ineligible with semantic_gap=true."
    )
    validation["repair_hints"] = list(dict.fromkeys(str(item) for item in hints if str(item).strip()))
    rule_results = list(validation.get("rule_results") or [])
    for risk in risks[:5]:
        rule_results.append(
            {
                "rule": "argument_count",
                "status": "fail",
                "findings": [
                    f"{risk.get('callee') or 'variadic call'} at {Path(str(risk.get('path') or '')).name}:{risk.get('line')} "
                    f"supplies {risk.get('visible_vararg_count')} varargs but one executable format candidate requires "
                    f"{risk.get('max_format_placeholder_count')} placeholders."
                ],
            }
        )
    validation["rule_results"] = rule_results
    validation["status"] = "fail"
    validation["campaign_eligible"] = False
    validation["semantic_gap"] = True
    validation["semantic_gap_kind"] = "campaign_blocking_semantic_gap"
    validation["fidelity"] = "semantic_gap_target"
    validation["summary"] = (
        (str(validation.get("summary") or "") + " ").strip()
        + "Runner consistency rejected the reconstruction because generated vararg parity evidence remains unresolved."
    ).strip()
    return validation


def _run_agent4_llm_validation(
    config: Dict[str, Any],
    input_data: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    output: Dict[str, Any],
    validation_dir: Path,
    validation_index: int,
    timeout_seconds: int,
    verbose: bool,
) -> Dict[str, Any]:
    validation_dir.mkdir(parents=True, exist_ok=True)
    validation_input = _build_agent4_validation_input(input_data, pipeline_state, output)
    (validation_dir / "validation_input.json").write_text(
        json.dumps(validation_input, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    validator_config = _agent4_validator_config(config)
    task_prompt = (
        "Validate Agent4 reconstruction output using the seven evaluation rules. "
        "Do not edit files. Return only the validator JSON."
    )
    success, parsed, raw = call_claude_agent(
        agent_config=validator_config,
        task_prompt=task_prompt,
        input_data=validation_input,
        phase_dir=validation_dir,
        timeout_seconds=timeout_seconds,
        verbose=verbose,
    )
    for src_name, dst_name in (
        ("agent4_llm_validator_prompt.txt", "validation_prompt.txt"),
        ("agent4_llm_validator_input_compact.json", "validation_input_compact.json"),
        ("agent4_llm_validator_raw_output.txt", "validation_raw_output.txt"),
    ):
        src = validation_dir / src_name
        if src.exists():
            try:
                (validation_dir / dst_name).write_text(src.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
            except OSError:
                pass
    if not (validation_dir / "validation_raw_output.txt").exists():
        (validation_dir / "validation_raw_output.txt").write_text(raw or "", encoding="utf-8")
    normalized = _normalize_agent4_llm_validation(
        parsed if success else {},
        success=success,
        error=str(parsed.get("error") if isinstance(parsed, dict) else "") or "Agent4 LLM validator call failed.",
    )
    normalized = _apply_agent4_global_storage_shape_consistency(normalized, validation_input)
    normalized = _apply_agent4_generated_vararg_parity_consistency(normalized, validation_input)
    normalized["validation_index"] = validation_index
    normalized["source_read_errors"] = validation_input.get("source_read_errors", [])
    normalized["artifact_paths"] = {
        "validation_input": str(validation_dir / "validation_input.json"),
        "validation_prompt": str(validation_dir / "validation_prompt.txt"),
        "validation_raw_output": str(validation_dir / "validation_raw_output.txt"),
        "validation_output": str(validation_dir / "validation_output.json"),
    }
    (validation_dir / "validation_output.json").write_text(
        json.dumps(normalized, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return normalized


def _run_agent4_compile_check(
    pipeline_state: Dict[str, Any],
    output: Dict[str, Any],
) -> Dict[str, Any]:
    source_resolution = _resolve_reconstruction_source_files(pipeline_state, output)
    resolved_sources = list(source_resolution.get("source_files_resolved") or [])
    missing = list(source_resolution.get("source_files_missing") or [])
    ambiguous = list(source_resolution.get("source_files_ambiguous") or [])
    clang_check = _run_clang_reconstruction_check(resolved_sources)
    compile_check = copy.deepcopy(clang_check)
    compile_check["source_resolution"] = source_resolution
    compile_check["source_files"] = resolved_sources
    if missing or ambiguous:
        compile_check["status"] = "failed"
        compile_check["reason"] = "source file resolution failed"
        compile_check["source_resolution_failed"] = True
    elif not resolved_sources:
        compile_check["status"] = "skipped"
        compile_check["reason"] = compile_check.get("reason") or "no resolved source files"
    return compile_check


def _agent4_finding(code: str, message: str, evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    finding = {"code": code, "message": message}
    if evidence:
        finding["evidence"] = evidence
    return finding


def _agent4_compile_blocking(compile_check: Dict[str, Any]) -> bool:
    return str(compile_check.get("status") or "").strip().lower() != "pass"


def _agent4_evaluator_blocking(validation: Dict[str, Any]) -> bool:
    status = str(validation.get("status") or "").strip().lower()
    return status != "pass" or bool(validation.get("violations"))


def _build_agent4_combined_validation(
    evaluator_validation: Dict[str, Any],
    compile_check: Dict[str, Any],
    validation_index: int,
    validation_dir: Path,
) -> Dict[str, Any]:
    evaluator_status = str(evaluator_validation.get("status") or "").strip().lower()
    if evaluator_status not in AGENT4_VALIDATOR_STATUS:
        evaluator_status = "fail"
    compiler_status = str(compile_check.get("status") or "").strip().lower()
    evaluator_violations = [str(item) for item in evaluator_validation.get("violations") or [] if str(item).strip()]
    compiler_diagnostics = [str(item) for item in compile_check.get("warnings") or [] if str(item).strip()]
    blocking_findings: List[Dict[str, Any]] = []
    diagnostic_findings: List[Dict[str, Any]] = []

    if evaluator_status != "pass" and not evaluator_violations:
        blocking_findings.append(
            _agent4_finding(
                "agent4_evaluator_status_not_pass",
                f"Agent4 evaluator returned status {evaluator_status!r}; only 'pass' can pass the combined gate.",
            )
        )
    for violation in evaluator_violations:
        code = violation.split(":", 1)[0] or "agent4_evaluator_violation"
        blocking_findings.append(_agent4_finding(code, violation))

    if compiler_status != "pass":
        evidence = {
            "status": compiler_status,
            "reason": compile_check.get("reason"),
            "returncode": compile_check.get("returncode"),
            "stderr_tail": str(compile_check.get("stderr_tail") or "")[-2000:],
        }
        blocking_findings.append(
            _agent4_finding(
                "agent4_compile_check_not_pass",
                f"Agent4 compiler syntax check returned status {compiler_status!r}.",
                evidence,
            )
        )
        for diagnostic in compiler_diagnostics[:12]:
            blocking_findings.append(_agent4_finding("agent4_compile_diagnostic", diagnostic))
    elif compiler_diagnostics:
        for diagnostic in compiler_diagnostics[:12]:
            diagnostic_findings.append(_agent4_finding("agent4_compile_warning", diagnostic))

    repair_hints = [str(item) for item in evaluator_validation.get("repair_hints") or [] if str(item).strip()]
    if compiler_status != "pass":
        repair_hints.append("Fix all compiler syntax errors reported by clang before changing Agent4 metadata.")
        repair_hints.extend(compiler_diagnostics[:12])
        stderr_tail = str(compile_check.get("stderr_tail") or "").strip()
        if stderr_tail:
            repair_hints.append(stderr_tail[-2000:])
    if evaluator_status != "pass" and not repair_hints:
        repair_hints.append("Address evaluator blocking findings and return evaluator status pass only when fixed.")

    status = "fail" if blocking_findings else "pass"
    artifact_paths = {
        "combined_validation": str(validation_dir / "agent4_combined_validation.json"),
        "compile_check": str(validation_dir / "agent4_compile_check.json"),
        "evaluator_validation": str((evaluator_validation.get("artifact_paths") or {}).get("validation_output") or ""),
    }
    return {
        "status": status,
        "validation_index": validation_index,
        "evaluator_status": evaluator_status,
        "compiler_status": compiler_status,
        "blocking_findings": blocking_findings,
        "diagnostic_findings": diagnostic_findings,
        "repair_hints": repair_hints,
        "evaluator_violations": evaluator_violations,
        "evaluator_rule_results": list(evaluator_validation.get("rule_results") or []),
        "compiler_command": list(compile_check.get("command") or []),
        "compiler_diagnostics": compiler_diagnostics,
        "compiler_stderr_tail": str(compile_check.get("stderr_tail") or "")[-4000:],
        "source_resolution": copy.deepcopy(compile_check.get("source_resolution") or {}),
        "artifact_paths": artifact_paths,
    }


def _run_agent4_combined_validation(
    config: Dict[str, Any],
    input_data: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    output: Dict[str, Any],
    validation_dir: Path,
    validation_index: int,
    timeout_seconds: int,
    verbose: bool,
) -> Dict[str, Any]:
    validation_dir.mkdir(parents=True, exist_ok=True)
    compile_check = _run_agent4_compile_check(pipeline_state, output)
    (validation_dir / "agent4_compile_check.json").write_text(
        json.dumps(compile_check, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    evaluator_validation = _run_agent4_llm_validation(
        config=config,
        input_data=input_data,
        pipeline_state=pipeline_state,
        output=output,
        validation_dir=validation_dir,
        validation_index=validation_index,
        timeout_seconds=timeout_seconds,
        verbose=verbose,
    )
    combined = _build_agent4_combined_validation(
        evaluator_validation=evaluator_validation,
        compile_check=compile_check,
        validation_index=validation_index,
        validation_dir=validation_dir,
    )
    (validation_dir / "agent4_combined_validation.json").write_text(
        json.dumps(combined, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return {
        "llm_reconstruction_validation": evaluator_validation,
        "agent4_compile_check": compile_check,
        "agent4_combined_validation": combined,
    }


def _apply_agent4_combined_validation(output: Dict[str, Any], validation: Dict[str, Any]) -> None:
    evaluator_validation = validation.get("llm_reconstruction_validation") or {}
    compile_check = validation.get("agent4_compile_check") or {}
    combined = validation.get("agent4_combined_validation") or {}
    output["llm_reconstruction_validation"] = copy.deepcopy(evaluator_validation)
    output["agent4_compile_check"] = copy.deepcopy(compile_check)
    output["agent4_combined_validation"] = copy.deepcopy(combined)
    if isinstance(output.get("reconstruction_fidelity"), dict) and "llm_reconstruction_fidelity" not in output:
        output["llm_reconstruction_fidelity"] = copy.deepcopy(output["reconstruction_fidelity"])
    output["source_to_sink_complete"] = bool(evaluator_validation.get("source_to_sink_complete"))
    output["campaign_eligible"] = bool(evaluator_validation.get("campaign_eligible"))
    output["semantic_gap"] = bool(evaluator_validation.get("semantic_gap"))
    output["semantic_gap_kind"] = str(evaluator_validation.get("semantic_gap_kind") or "none")
    output["critical_semantic_stubs"] = list(evaluator_validation.get("critical_semantic_stubs") or [])
    output["fidelity"] = str(evaluator_validation.get("fidelity") or "semantic_gap_target")
    output["reconstruction_fidelity"] = {
        "status": combined.get("status"),
        "violations": [
            str(item.get("message") or item.get("code") or "")
            for item in combined.get("blocking_findings") or []
            if isinstance(item, dict)
        ],
        "rule_results": list(evaluator_validation.get("rule_results") or []),
        "semantic_equivalence_notes": list(evaluator_validation.get("semantic_equivalence_notes") or []),
        "repair_hints": list(combined.get("repair_hints") or []),
        "critical_semantic_stubs": list(evaluator_validation.get("critical_semantic_stubs") or []),
        "semantic_gap_kind": str(evaluator_validation.get("semantic_gap_kind") or "none"),
        "dataflow_influence_status": (
            "confirmed_source_to_sink_influence"
            if evaluator_validation.get("source_to_sink_complete")
            else "source_reaches_sink_argument_false"
        ),
        "llm_validator": True,
        "compiler_check": True,
        "agent4_combined_validation": True,
    }
    if combined.get("status") != "pass":
        output["status"] = "failed"
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        if output.get("fidelity") != "failed":
            output["fidelity"] = "semantic_gap_target"
        output["error"] = "Agent4 combined evaluator/compiler validation failed: " + "; ".join(
            str(item.get("message") or item.get("code") or "unknown finding")
            for item in combined.get("blocking_findings") or []
        )
    elif output.get("status") in {"failed", "error"}:
        output["status"] = "semantic_gap" if output.get("semantic_gap") else "success"
        output.pop("error", None)


def _agent4_validation_failed(validation: Dict[str, Any]) -> bool:
    combined = validation.get("agent4_combined_validation") if isinstance(validation, dict) else {}
    if isinstance(combined, dict):
        return str(combined.get("status") or "").lower() != "pass"
    return str(validation.get("status") or "").lower() != "pass" or bool(validation.get("violations"))


def _agent4_missing_required_blocks(
    input_data: Dict[str, Any], validation: Dict[str, Any]
) -> List[Dict[str, Any]]:
    fidelity = validation.get("reconstruction_fidelity") or {}
    label_check = fidelity.get("label_block_check") or {}
    wanted = {
        (str(item.get("function") or ""), str(item.get("label") or ""))
        for item in label_check.get("missing_required_label_blocks") or []
        if isinstance(item, dict)
    }
    wanted.update(
        (str(item.get("function") or ""), str(item.get("label") or ""))
        for item in label_check.get("missing_goto_targets") or []
        if isinstance(item, dict)
    )
    blocks: List[Dict[str, Any]] = []
    evidence = input_data.get("reconstruction_control_flow_evidence") or {}
    for function in evidence.get("functions") or []:
        if not isinstance(function, dict):
            continue
        function_name = str(function.get("function") or "")
        for block in function.get("required_label_blocks") or []:
            if not isinstance(block, dict):
                continue
            key = (function_name, str(block.get("label") or ""))
            if key in wanted:
                blocks.append({"function": function_name, **copy.deepcopy(block)})
    return blocks


def _build_agent4_recovery_hints(
    input_data: Dict[str, Any], output: Dict[str, Any], validation: Dict[str, Any]
) -> Dict[str, Any]:
    combined = validation.get("agent4_combined_validation") if isinstance(validation, dict) else {}
    evaluator = validation.get("llm_reconstruction_validation") if isinstance(validation, dict) else {}
    compile_check = validation.get("agent4_compile_check") if isinstance(validation, dict) else {}
    if isinstance(combined, dict) and combined:
        return {
            "edit_existing_files_only": True,
            "do_not_regenerate_complete_functions": True,
            "do_not_rename_existing_variables": True,
            "preserve_passing_control_flow": True,
            "source_files": list(output.get("source_files") or []),
            "combined_blocking_findings": list(combined.get("blocking_findings") or []),
            "combined_diagnostic_findings": list(combined.get("diagnostic_findings") or []),
            "evaluator_status": combined.get("evaluator_status"),
            "evaluator_rule_results": list(combined.get("evaluator_rule_results") or []),
            "evaluator_violations": list(combined.get("evaluator_violations") or []),
            "evaluator_repair_hints": list((evaluator or {}).get("repair_hints") or []),
            "compiler_status": combined.get("compiler_status"),
            "compiler_command": list(combined.get("compiler_command") or []),
            "compiler_diagnostics": list(combined.get("compiler_diagnostics") or []),
            "compiler_stderr_tail": str(combined.get("compiler_stderr_tail") or ""),
            "source_resolution": copy.deepcopy((compile_check or {}).get("source_resolution") or {}),
            "repair_hints": list(combined.get("repair_hints") or []),
            "source_read_errors": list((evaluator or {}).get("source_read_errors") or []),
            "semantic_equivalence_notes": list((evaluator or {}).get("semantic_equivalence_notes") or []),
            "instruction": (
                "Edit only the failing locations identified by combined evaluator/compiler validation. "
                "Fix compiler blocking errors first, then address semantic evaluator findings. Preserve existing "
                "correct code. Do not clear semantic stubs, delete source/sink evidence, or set campaign_eligible=true "
                "unless the underlying code issues are actually fixed."
            ),
        }
    if validation.get("llm_validator") or "rule_results" in validation:
        return {
            "edit_existing_files_only": True,
            "do_not_regenerate_complete_functions": True,
            "do_not_rename_existing_variables": True,
            "preserve_passing_control_flow": True,
            "source_files": list(output.get("source_files") or []),
            "violations": list(validation.get("violations") or []),
            "repair_hints": list(validation.get("repair_hints") or []),
            "rule_results": list(validation.get("rule_results") or []),
            "source_read_errors": list(validation.get("source_read_errors") or []),
            "semantic_equivalence_notes": list(validation.get("semantic_equivalence_notes") or []),
            "instruction": (
                "Edit only the failing locations identified by the LLM validator. Preserve existing correct code. "
                "Do not clear semantic stubs, source-to-sink gaps, or set campaign_eligible=true unless the validator "
                "concerns are actually addressed."
            ),
        }
    fidelity = validation.get("reconstruction_fidelity") or {}
    clang_check = fidelity.get("clang_check") or {}
    label_check = fidelity.get("label_block_check") or {}
    source_resolution = validation.get("source_resolution") or {}
    return {
        "edit_existing_files_only": True,
        "do_not_regenerate_complete_functions": True,
        "do_not_rename_existing_variables": True,
        "preserve_passing_control_flow": True,
        "source_files": list(validation.get("source_files") or output.get("source_files") or []),
        "source_resolution": source_resolution,
        "clang_diagnostics": list(clang_check.get("warnings") or []),
        "clang_stderr_tail": str(clang_check.get("stderr_tail") or "")[-4000:],
        "violations": list(fidelity.get("violations") or []),
        "missing_required_blocks": _agent4_missing_required_blocks(input_data, validation),
        "missing_required_statements": list(label_check.get("missing_required_label_statements") or []),
        "missing_goto_targets": list(label_check.get("missing_goto_targets") or []),
        "missing_required_function_definitions": list(
            label_check.get("missing_required_function_definitions") or []
        ),
        "instruction": (
            "Edit only the listed existing reconstruction files and only the failing locations. "
            "Do not regenerate complete functions, rename variables, restructure passing control flow, "
            "or delete code. Address every deterministic violation, then return the normal Agent4 JSON."
        ),
    }


def _run_agent4_spsc_gate_precheck(
    pipeline_state: Dict[str, Any],
    output: Dict[str, Any],
    *,
    output_base: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run Agent4's SPSC reconstruction gate without committing state gates.

    The precheck intentionally evaluates against a deep-copied pipeline state:
    run_reconstruction_gate() binds symbolic results back into semantic
    contract quality, and the first failed SPSC attempt must not pollute the
    authoritative state before Agent4 gets its one repair chance.
    """
    temp_state = copy.deepcopy(pipeline_state) if isinstance(pipeline_state, dict) else {}
    if output_base is not None:
        temp_state["output_dir"] = str(output_base)
    if not any(
        isinstance(ref, dict) and ref.get("role") == "original"
        for contract in temp_state.get("semantic_contracts") or []
        if isinstance(contract, dict)
        for ref in contract.get("symbolic_path_contract_refs") or []
    ):
        temp_state["original_spsc_summary"] = construct_original_spsc_artifacts(temp_state)
    source_resolution = _resolve_reconstruction_source_files(temp_state, output)
    existing = list(source_resolution.get("source_files_resolved") or [])
    if existing:
        output["source_files"] = existing
    output["source_resolution"] = source_resolution
    construct_reconstructed_spsc_artifacts(temp_state, output, output_base=output_base)
    return run_reconstruction_gate(temp_state, output)


def _agent4_spsc_gate_has_symbolic_failure(gate: Dict[str, Any]) -> bool:
    if str(gate.get("status") or "").lower() != "fail":
        return False
    evidence = gate.get("evidence") if isinstance(gate.get("evidence"), dict) else {}
    symbolic = evidence.get("symbolic_equivalence") if isinstance(evidence.get("symbolic_equivalence"), dict) else {}
    if symbolic.get("blocking_contract_ids"):
        return True
    for finding in gate.get("blocking_findings") or []:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("code") or "").startswith("symbolic_"):
            return True
    return False


def _agent4_spsc_gate_equivalence_status(output: Dict[str, Any], gate: Dict[str, Any]) -> str:
    gate_data = output.get("symbolic_equivalence_gate")
    if isinstance(gate_data, dict) and gate_data.get("equivalence_status"):
        return str(gate_data.get("equivalence_status") or "")
    evidence = gate.get("evidence") if isinstance(gate.get("evidence"), dict) else {}
    symbolic = evidence.get("symbolic_equivalence") if isinstance(evidence.get("symbolic_equivalence"), dict) else {}
    statuses = [
        str(item.get("status") or "")
        for item in symbolic.get("contracts") or []
        if isinstance(item, dict) and item.get("required")
    ]
    if statuses:
        return statuses[0]
    return str(output.get("bounded_semantic_equivalence") or "")


def _agent4_symbolic_failure_results(output: Dict[str, Any]) -> List[Dict[str, Any]]:
    gate = output.get("symbolic_equivalence_gate") if isinstance(output.get("symbolic_equivalence_gate"), dict) else {}
    results = gate.get("results") if isinstance(gate.get("results"), list) else output.get("symbolic_equivalence_results")
    if not isinstance(results, list):
        return []
    failures: List[Dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        status = str(result.get("equivalence_status") or "not_generated")
        if status == "bounded_path_equivalent":
            continue
        counterexample = result.get("counterexample") if isinstance(result.get("counterexample"), dict) else {}
        failures.append(
            {
                "contract_id": str(result.get("contract_id") or ""),
                "path_id": str(result.get("path_id") or ""),
                "equivalence_status": status,
                "solver_result": str(result.get("solver_result") or "unknown"),
                "unverified_obligations": list(result.get("unverified_obligations") or []),
                "original_contract": str(result.get("original_contract") or ""),
                "reconstructed_contract": str(result.get("reconstructed_contract") or ""),
                "counterexample": {
                    "input_model": dict(counterexample.get("input_model") or {}),
                    "first_divergent_event": counterexample.get("first_divergent_event"),
                    "original_value": counterexample.get("original_value"),
                    "reconstructed_value": counterexample.get("reconstructed_value"),
                },
            }
        )
    return failures


def _build_agent4_spsc_recovery_hints(output: Dict[str, Any], gate: Dict[str, Any]) -> Dict[str, Any]:
    """Build deterministic SPSC failure feedback for Agent4's one repair pass."""
    return {
        "edit_existing_files_only": True,
        "do_not_regenerate_complete_functions": True,
        "do_not_rename_existing_variables": True,
        "preserve_passing_control_flow": True,
        "source_files": list(output.get("source_files") or []),
        "source_resolution": copy.deepcopy(output.get("source_resolution") or {}),
        "gate_status": gate.get("status"),
        "gate_reasons": list(gate.get("reasons") or []),
        "blocking_findings": list(gate.get("blocking_findings") or []),
        "bounded_semantic_equivalence": _agent4_spsc_gate_equivalence_status(output, gate),
        "failed_paths": _agent4_symbolic_failure_results(output),
        "instruction": (
            "The deterministic SPSC gate failed after Agent4 evaluator/compiler validation passed. "
            "Edit only existing reconstructed source files. Prioritize the counterexample: make the "
            "reconstructed path condition, sink/event trace, observable outputs, and final-state projection "
            "match the original SPSC. Do not bypass the gate by editing metadata, deleting sink calls, clearing "
            "symbolic_path_contract_refs or symbolic_contract_pairs, or setting campaign_eligible=true without "
            "fixing the underlying code."
        ),
    }


def _run_agent4_spsc_gate_repair_once(
    config: Dict[str, Any],
    task_prompt: str,
    input_data: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    agent_dir: Path,
    output: Dict[str, Any],
    initial_gate: Dict[str, Any],
    repair_timeout: int,
    verbose: bool,
) -> Tuple[bool, Dict[str, Any], Dict[str, Any]]:
    """Give Agent4 exactly one SPSC-counterexample-driven repair chance."""
    repair_dir = agent_dir / "spsc_repair_01"
    repair_dir.mkdir(parents=True, exist_ok=True)
    spsc_hints = _build_agent4_spsc_recovery_hints(output, initial_gate)
    initial_equivalence_status = _agent4_spsc_gate_equivalence_status(output, initial_gate)
    recovery_input = copy.deepcopy(input_data)
    recovery_input["recovery_mode"] = True
    recovery_input["spsc_gate_failure"] = copy.deepcopy(spsc_hints)
    recovery_input["recovery_hints"] = {
        "spsc_gate_failure": copy.deepcopy(spsc_hints),
        "instruction": spsc_hints["instruction"],
    }
    recovery_task = (
        task_prompt
        + "\n\nRECOVERY MODE: deterministic SPSC gate failed after Agent4 evaluator/compiler validation passed. "
        "Edit the existing generated files in place. Use recovery_hints.spsc_gate_failure, especially any "
        "counterexample input_model and first_divergent_event, to make the reconstructed control flow and sink/event "
        "trace semantically equivalent to the original SPSC. Do not change metadata, delete evidence, or fake "
        "campaign eligibility. After editing files, output exactly one JSON object only: no prose, no Markdown fences, "
        "no explanation. The first output character must be '{' and status must be one of success, failed, error, "
        "semantic_gap."
    )
    repair_success, repair_output, repair_raw = call_claude_agent(
        agent_config=config,
        task_prompt=recovery_task,
        input_data=recovery_input,
        phase_dir=repair_dir,
        timeout_seconds=repair_timeout,
        verbose=verbose,
    )
    if repair_success and isinstance(repair_output, dict):
        merged = copy.deepcopy(output)
        merged.update(repair_output)
        output = finalize_agent_output_record(
            "agent4_decompiler", merged, recovery_input, repair_dir
        )

    validation = _run_agent4_combined_validation(
        config=config,
        input_data=recovery_input,
        pipeline_state=pipeline_state,
        output=output,
        validation_dir=repair_dir / "agent4_validation_spsc_01",
        validation_index=101,
        timeout_seconds=repair_timeout,
        verbose=verbose,
    )
    _apply_agent4_combined_validation(output, validation)
    combined = validation.get("agent4_combined_validation") or {}
    report_path = str((combined.get("artifact_paths") or {}).get("combined_validation") or "")

    if _agent4_validation_failed(validation):
        output["spsc_gate_repair"] = {
            "attempted": True,
            "attempt_count": 1,
            "max_attempts": 1,
            "status": "validation_failed",
            "initial_gate_status": initial_gate.get("status"),
            "initial_equivalence_status": initial_equivalence_status,
            "initial_reasons": list(initial_gate.get("reasons") or []),
            "final_gate_status": "not_run",
            "final_equivalence_status": "not_run",
            "final_reasons": [],
            "repair_dir": str(repair_dir),
            "validator_report_path": report_path,
            "llm_call_success": bool(repair_success),
            "raw_output_present": bool(repair_raw),
        }
        return False, output, initial_gate

    final_gate = _run_agent4_spsc_gate_precheck(
        pipeline_state,
        output,
        output_base=Path(str(pipeline_state.get("output_dir") or input_data.get("output_dir") or ".")),
    )
    final_failed = _agent4_spsc_gate_has_symbolic_failure(final_gate)
    output["spsc_gate_repair"] = {
        "attempted": True,
        "attempt_count": 1,
        "max_attempts": 1,
        "status": "repair_exhausted" if final_failed else "repaired",
        "initial_gate_status": initial_gate.get("status"),
        "initial_equivalence_status": initial_equivalence_status,
        "initial_reasons": list(initial_gate.get("reasons") or []),
        "final_gate_status": final_gate.get("status"),
        "final_equivalence_status": _agent4_spsc_gate_equivalence_status(output, final_gate),
        "final_reasons": list(final_gate.get("reasons") or []),
        "repair_dir": str(repair_dir),
        "validator_report_path": report_path,
        "llm_call_success": bool(repair_success),
        "raw_output_present": bool(repair_raw),
    }
    return True, output, final_gate


def _save_agent4_validation_report(directory: Path, validation: Dict[str, Any]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "reconstruction_validation_report.json"
    path.write_text(json.dumps(validation, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _run_agent4_reconstruction_repair_loop(
    config: Dict[str, Any],
    task_prompt: str,
    input_data: Dict[str, Any],
    pipeline_state: Dict[str, Any],
    agent_dir: Path,
    initial_success: bool,
    initial_output: Dict[str, Any],
    initial_raw: str,
    verbose: bool,
) -> Tuple[bool, Dict[str, Any], str]:
    """Validate Agent4 artifacts with combined evaluator/compiler checks and repair failures in place."""
    output = copy.deepcopy(initial_output) if isinstance(initial_output, dict) else {}
    max_attempts, repair_timeout = _agent4_repair_config()
    validation = _run_agent4_combined_validation(
        config=config,
        input_data=input_data,
        pipeline_state=pipeline_state,
        output=output,
        validation_dir=agent_dir / "agent4_validation_00",
        validation_index=0,
        timeout_seconds=repair_timeout,
        verbose=verbose,
    )
    combined = validation.get("agent4_combined_validation") or {}
    initial_report_path = str((combined.get("artifact_paths") or {}).get("combined_validation") or "")
    initial_violations = [
        str(item.get("message") or item.get("code") or "")
        for item in combined.get("blocking_findings") or []
        if isinstance(item, dict)
    ]
    initial_validation_status = combined.get("status")
    attempt_reports: List[Dict[str, Any]] = []
    attempt_count = 0

    while _agent4_validation_failed(validation) and attempt_count < max_attempts:
        attempt_count += 1
        repair_dir = agent_dir / f"repair_{attempt_count:02d}"
        repair_dir.mkdir(parents=True, exist_ok=True)
        recovery_input = copy.deepcopy(input_data)

        # When the initial run produced zero source files (e.g. timeout),
        # recovery mode with "edit existing files" is structurally broken.
        # Fall back to a fresh full generation with a longer timeout instead.
        source_files_exist = bool(output.get("source_files") or [])
        if not source_files_exist:
            recovery_input["recovery_mode"] = False
            recovery_input.pop("recovery_hints", None)
            recovery_task = (
                task_prompt
                + "\n\nRETRY: The previous attempt produced no source files (possibly timed out). "
                "Regenerate from scratch. Read decompile files, reconstruct C source, write files, "
                "then output JSON. Do NOT wait for recovery hints — there are no existing files to edit."
            )
            retry_timeout = max(repair_timeout * 2, 600)
        else:
            recovery_input["recovery_mode"] = True
            recovery_input["recovery_hints"] = _build_agent4_recovery_hints(
                input_data, output, validation
            )
            recovery_task = (
                task_prompt
                + "\n\nRECOVERY MODE: Agent4 combined evaluator/compiler validation failed. "
                "Edit the existing generated files in place. Make the smallest local changes needed "
                "to satisfy recovery_hints. Fix compiler blocking errors first, then semantic evaluator findings. "
                "Do not rewrite complete functions, optimize control flow, delete source/sink evidence, or fake eligibility. "
                "After editing files, output exactly one JSON object only: no prose, no Markdown fences, no explanation. "
                "The first output character must be '{' and status must be one of success, failed, error, semantic_gap."
            )
            retry_timeout = repair_timeout
        repair_success, repair_output, repair_raw = call_claude_agent(
            agent_config=config,
            task_prompt=recovery_task,
            input_data=recovery_input,
            phase_dir=repair_dir,
            timeout_seconds=retry_timeout,
            verbose=verbose,
        )
        if repair_success and isinstance(repair_output, dict):
            merged = copy.deepcopy(output)
            merged.update(repair_output)
            output = finalize_agent_output_record(
                "agent4_decompiler", merged, recovery_input, repair_dir
            )
        validation = _run_agent4_combined_validation(
            config=config,
            input_data=recovery_input,
            pipeline_state=pipeline_state,
            output=output,
            validation_dir=repair_dir / f"agent4_validation_{attempt_count:02d}",
            validation_index=attempt_count,
            timeout_seconds=repair_timeout,
            verbose=verbose,
        )
        combined = validation.get("agent4_combined_validation") or {}
        report_path = str((combined.get("artifact_paths") or {}).get("combined_validation") or "")
        remaining = [
            str(item.get("message") or item.get("code") or "")
            for item in combined.get("blocking_findings") or []
            if isinstance(item, dict)
        ]
        attempt_reports.append(
            {
                "attempt": attempt_count,
                "llm_call_success": bool(repair_success),
                "validation_status": combined.get("status"),
                "llm_validation_status": (validation.get("llm_reconstruction_validation") or {}).get("status"),
                "compiler_status": (validation.get("agent4_compile_check") or {}).get("status"),
                "combined_validation_status": combined.get("status"),
                "remaining_violations": remaining,
                "report_path": str(report_path),
                "llm_validation_report_path": str(
                    ((validation.get("llm_reconstruction_validation") or {}).get("artifact_paths") or {}).get(
                        "validation_output"
                    )
                    or ""
                ),
                "combined_validation_report_path": str(report_path),
                "raw_output_present": bool(repair_raw),
            }
        )

    source_resolution = _resolve_reconstruction_source_files(pipeline_state, output)
    resolved_sources = list(source_resolution.get("source_files_resolved") or [])
    if resolved_sources:
        output["source_files"] = resolved_sources
    _apply_agent4_combined_validation(output, validation)
    repaired = not _agent4_validation_failed(validation) and attempt_count > 0
    exhausted = _agent4_validation_failed(validation)
    combined = validation.get("agent4_combined_validation") or {}
    remaining_violations = [
        str(item.get("message") or item.get("code") or "")
        for item in combined.get("blocking_findings") or []
        if isinstance(item, dict)
    ]
    output["reconstruction_repair"] = {
        "attempted": attempt_count > 0,
        "attempt_count": attempt_count,
        "max_attempts": max_attempts,
        "status": "repaired" if repaired else ("repair_exhausted" if exhausted else "not_needed"),
        "initial_validation_status": initial_validation_status,
        "initial_violations": initial_violations,
        "remaining_violations": remaining_violations,
        "initial_report_path": str(initial_report_path),
        "attempt_reports": attempt_reports,
    }
    if exhausted:
        output["status"] = "failed"
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        if output.get("fidelity") != "failed":
            output["fidelity"] = "semantic_gap_target"
        output["error"] = (
            f"Agent4 reconstruction repair exhausted after {attempt_count} attempt(s): "
            + "; ".join(remaining_violations or ["unknown violation"])
        )
        return False, output, initial_raw
    output.pop("error", None)
    agent4_success = bool(initial_success or repaired)
    if not agent4_success:
        return False, output, initial_raw

    initial_spsc_gate = _run_agent4_spsc_gate_precheck(
        pipeline_state,
        output,
        output_base=Path(str(pipeline_state.get("output_dir") or input_data.get("output_dir") or ".")),
    )
    if _agent4_spsc_gate_has_symbolic_failure(initial_spsc_gate):
        spsc_success, output, _final_spsc_gate = _run_agent4_spsc_gate_repair_once(
            config=config,
            task_prompt=task_prompt,
            input_data=input_data,
            pipeline_state=pipeline_state,
            agent_dir=agent_dir,
            output=output,
            initial_gate=initial_spsc_gate,
            repair_timeout=repair_timeout,
            verbose=verbose,
        )
        if not spsc_success:
            return False, output, initial_raw
    else:
        output["spsc_gate_repair"] = {
            "attempted": False,
            "attempt_count": 0,
            "max_attempts": 1,
            "status": "not_needed",
            "initial_gate_status": initial_spsc_gate.get("status"),
            "initial_equivalence_status": _agent4_spsc_gate_equivalence_status(output, initial_spsc_gate),
            "initial_reasons": list(initial_spsc_gate.get("reasons") or []),
            "final_gate_status": initial_spsc_gate.get("status"),
            "final_equivalence_status": _agent4_spsc_gate_equivalence_status(output, initial_spsc_gate),
            "final_reasons": list(initial_spsc_gate.get("reasons") or []),
        }
    return agent4_success, output, initial_raw


def build_prompt_input_manifest(
    agent_id: str,
    runtime_input: Dict[str, Any],
    prompt_input: Dict[str, Any],
) -> Dict[str, Any]:
    runtime_keys = sorted(runtime_input)
    prompt_keys = sorted(prompt_input)
    return {
        "version": 1,
        "agent_id": agent_id,
        "runtime_input_keys": runtime_keys,
        "prompt_input_keys": prompt_keys,
        "omitted_from_prompt": sorted(set(runtime_keys) - set(prompt_keys)),
        "runtime_input_chars": len(json.dumps(runtime_input, ensure_ascii=False)),
        "prompt_input_chars": len(json.dumps(prompt_input, ensure_ascii=False)),
        "runtime_field_sizes": {
            key: len(json.dumps(runtime_input.get(key), ensure_ascii=False))
            for key in runtime_keys
        },
        "prompt_field_sizes": {
            key: len(json.dumps(prompt_input.get(key), ensure_ascii=False))
            for key in prompt_keys
        },
    }


def execute_agent(
    agent_id: str,
    pipeline_state: Dict[str, Any],
    phase_dir: Path,
    timeout_seconds: int = 300,
    verbose: bool = False,
) -> Tuple[bool, Dict[str, Any], str]:
    """Execute a single agent via Claude Code CLI."""
    config = load_agent_config(agent_id)
    agent_name = config["name"]

    # Keep deterministic runner context separate from the prompt-facing view.
    # Enforcement/gate code may need authoritative upstream artifacts that are
    # intentionally omitted from the LLM prompt.
    runtime_input = build_agent_input(agent_id, config, pipeline_state)
    input_data = runtime_input
    if config.get("llm", {}).get("required"):
        input_data = build_llm_input_view(agent_id, runtime_input, pipeline_state)

    # Create agent-specific subdirectory and persist the exact effective input
    # used for this invocation. This keeps prompt/input compaction auditable.
    agent_dir = phase_dir / sanitize_filename(agent_id)
    agent_dir.mkdir(exist_ok=True)
    (agent_dir / f"{sanitize_filename(agent_id)}_input_runtime.json").write_text(
        json.dumps(runtime_input, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (agent_dir / f"{sanitize_filename(agent_id)}_input_effective.json").write_text(
        json.dumps(input_data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    prompt_manifest = build_prompt_input_manifest(agent_id, runtime_input, input_data)
    (agent_dir / "prompt_input_manifest.json").write_text(
        json.dumps(prompt_manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    skip_reason = should_skip_agent(agent_id, config, input_data, pipeline_state)
    if skip_reason:
        output = {"status": "failed", "error": skip_reason, "skipped_by_evidence_gate": True}
        return False, output, ""

    # Build task description
    task_prompt = build_task_prompt(agent_id, config, input_data, pipeline_state)

    if verbose:
        print(f"\n  ▶ {agent_name} ({agent_id})")
        print(f"    Input keys: {list(input_data.keys())}")

    deterministic_result = run_deterministic_agent(
        agent_id=agent_id,
        config=config,
        input_data=runtime_input,
        phase_dir=phase_dir,
        timeout_seconds=timeout_seconds,
        verbose=verbose,
    )
    if deterministic_result is not None:
        success, output, raw_text = deterministic_result
        output = finalize_agent_output_record(agent_id, output, runtime_input, agent_dir)
        if output:
            out_path = agent_dir / f"{sanitize_filename(agent_id)}_output.json"
            out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
        raw_path = agent_dir / f"{sanitize_filename(agent_id)}_raw_output.txt"
        raw_path.write_text(raw_text or "", encoding="utf-8")
        return success, output, raw_text

    if agent_id == "agent35_semantic_analyst":
        success, output, raw_text = execute_agent35_batches(
            config,
            task_prompt,
            input_data,
            agent_dir,
            timeout_seconds,
            verbose,
        )
        output = finalize_agent_output_record(agent_id, output, runtime_input, agent_dir)
        if output:
            out_path = agent_dir / f"{sanitize_filename(agent_id)}_output.json"
            out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
        raw_path = agent_dir / f"{sanitize_filename(agent_id)}_raw_output.txt"
        raw_path.write_text(raw_text or "", encoding="utf-8")
        return success, output, raw_text

    # Invoke Claude CLI
    success, output, raw_text = call_claude_agent(
        agent_config=config,
        task_prompt=task_prompt,
        input_data=input_data,
        phase_dir=agent_dir,
        timeout_seconds=timeout_seconds,
        verbose=verbose,
    )
    output = finalize_agent_output_record(agent_id, output, runtime_input, agent_dir)

    if agent_id == "agent4_decompiler" and isinstance(output, dict):
        success, output, raw_text = _run_agent4_reconstruction_repair_loop(
            config=config,
            task_prompt=task_prompt,
            input_data=input_data,
            pipeline_state=pipeline_state,
            agent_dir=agent_dir,
            initial_success=success,
            initial_output=output,
            initial_raw=raw_text,
            verbose=verbose,
        )

    # Save structured output
    if output:
        out_path = agent_dir / f"{sanitize_filename(agent_id)}_output.json"
        out_path.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")

    return success, output, raw_text


PROMPT_INPUT_VIEW_VERSION = 2


def _compact_nonempty(source: Any, keys: Iterable[str]) -> Dict[str, Any]:
    if not isinstance(source, dict):
        return {}
    return {
        key: copy.deepcopy(source.get(key))
        for key in keys
        if key in source and source.get(key) not in (None, "", [], {})
    }


def _compact_named_endpoint(value: Any, keys: Iterable[str]) -> Dict[str, Any]:
    if isinstance(value, dict):
        return _compact_nonempty(value, keys)
    name = str(value or "").strip()
    return {"name": name} if name else {}


def _reconstruction_contract_prompt_view(contract: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only evidence that can change Agent4 reconstruction decisions."""
    if not isinstance(contract, dict):
        return {}
    obligations = []
    for item in contract.get("semantic_obligations") or []:
        compact = _compact_nonempty(item, ("function", "role", "obligation", "reason"))
        if compact:
            obligations.append(compact)
    return {
        key: value
        for key, value in {
            "contract_id": str(contract.get("contract_id") or ""),
            "entry": _compact_named_endpoint(contract.get("entry"), ("name", "address", "receiver")),
            "sink": _compact_named_endpoint(
                contract.get("sink"),
                ("name", "function", "address", "addr", "category", "vulnerability_classes", "wrapped_sink"),
            ),
            "call_path": copy.deepcopy(contract.get("call_path") or []),
            "required_call_edges": copy.deepcopy(contract.get("required_call_edges") or []),
            "semantic_obligations": obligations,
            "symbolic_path_contract_refs": copy.deepcopy(contract.get("symbolic_path_contract_refs") or []),
            "symbolic_path_contract_summaries": copy.deepcopy(
                contract.get("symbolic_path_contract_summaries") or []
            ),
            "input_channel": _compact_nonempty(contract.get("input_channel"), ("kind", "delivery", "receiver")),
            "input_dependency_hypothesis": _compact_nonempty(
                contract.get("input_dependency_hypothesis"),
                ("summary", "chain", "evidence", "confidence"),
            ),
        }.items()
        if value not in (None, "", [], {})
    }


def _control_flow_prompt_view(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Retain required label closure, but omit collector diagnostics and counts."""
    functions = []
    for item in evidence.get("functions") or [] if isinstance(evidence, dict) else []:
        if not isinstance(item, dict):
            continue
        required = []
        for block in item.get("required_label_blocks") or []:
            compact = _compact_nonempty(
                block,
                ("label", "block_type", "block", "goto_targets", "key_assignments", "key_calls"),
            )
            if compact:
                required.append(compact)
        functions.append(
            {
                key: value
                for key, value in {
                    "function": item.get("function", ""),
                    "role": item.get("role", ""),
                    "required_label_blocks": required,
                }.items()
                if value not in (None, "", [], {})
            }
        )
    return {"functions": functions} if functions else {}


def _reconstruction_semantic_prompt_view(evidence: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(evidence, dict):
        return {}
    return {
        key: copy.deepcopy(evidence.get(key))
        for key in (
            "version",
            "collector",
            "sources",
            "variadic_wrappers",
            "varargs_dataflow_suspicion",
            "expected_sink_chain",
            "vulnerability_classes",
            "positive_evidence",
            "negative_evidence",
            "expected_source_influence",
            "input_dependency_explanation",
            "input_dependency_gap",
        )
        if evidence.get(key) not in (None, "", [], {})
    }


def _call_argument_count_prompt_view(evidence: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(evidence, dict):
        return {}
    return {
        key: copy.deepcopy(evidence.get(key))
        for key in (
            "version",
            "collector",
            "callsite_findings",
            "callee_signature_findings",
            "asm_argument_findings",
            "unresolved_argument_count_risks",
        )
        if evidence.get(key) not in (None, "", [], {})
    }


DECOMPILE_SOURCE_INLINE_MAX_BYTES = 8192


def _inline_decompile_sources(
    decompile_files: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Inline decompile source text for small files to save tool-call round trips.

    When a decompile file is under DECOMPILE_SOURCE_INLINE_MAX_BYTES, embed its
    content directly in the prompt so the LLM can read it without issuing
    separate Read tool calls. Larger files keep only the path to avoid
    consuming the prompt budget.
    """
    if not decompile_files:
        return decompile_files
    result: List[Dict[str, Any]] = []
    for item in decompile_files:
        entry = copy.deepcopy(item) if isinstance(item, dict) else {"path": str(item)}
        path_str = str(entry.get("path") or "")
        if not path_str:
            result.append(entry)
            continue
        file_path = Path(path_str).expanduser()
        if not file_path.exists() or not file_path.is_file():
            result.append(entry)
            continue
        try:
            file_size = file_path.stat().st_size
        except OSError:
            result.append(entry)
            continue
        if file_size <= DECOMPILE_SOURCE_INLINE_MAX_BYTES:
            try:
                entry["source"] = file_path.read_text(encoding="utf-8", errors="replace")
                entry["source_inlined"] = True
                entry["source_size_bytes"] = file_size
            except OSError:
                entry["source_inlined"] = False
        else:
            entry["source_inlined"] = False
            entry["source_size_bytes"] = file_size
        result.append(entry)
    return result


def _agent6_quality_guard(input_data: Dict[str, Any]) -> Dict[str, Any]:
    fidelity = input_data.get("reconstruction_fidelity")
    fidelity = fidelity if isinstance(fidelity, dict) else {}
    return {
        "contract_id": str(input_data.get("selected_contract_id") or ""),
        "campaign_eligible": bool(input_data.get("campaign_eligible", False)),
        "semantic_gap": bool(input_data.get("semantic_gap", False)),
        "source_to_sink_complete": bool(input_data.get("source_to_sink_complete", False)),
        "hook_enforcement_status": str(input_data.get("hook_enforcement_status") or ""),
        "reconstruction_status": str(fidelity.get("status") or ""),
        "blocking_finding_codes": [str(item) for item in fidelity.get("violations") or []],
    }


def build_llm_input_view(agent_id: str, input_data: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """Construct an allowlisted prompt view from scratch.

    The full runtime input remains available to deterministic enforcement and
    gates, but is never copied wholesale into an LLM prompt.
    """
    version = {"input_view_version": PROMPT_INPUT_VIEW_VERSION}
    if agent_id == "agent1_entry_identifier":
        view = {**version, "ida_export_dir": str(input_data.get("ida_export_dir") or "")}
        if input_data.get("full_analysis"):
            view["full_analysis"] = True
        return view

    if agent_id == "agent35_semantic_analyst":
        candidates = copy.deepcopy(input_data.get("analysis_candidates") or [])
        summary = input_data.get("candidate_summary") if isinstance(input_data.get("candidate_summary"), dict) else {}
        return {
            **version,
            "candidate_summary": {
                "candidate_count": len(candidates),
                "batch_policy": "bounded_contract_evidence",
            },
            "analysis_candidates": candidates,
        }

    if agent_id == "agent4_decompiler":
        view = {
            **version,
            "ida_export_dir": str(input_data.get("ida_export_dir") or ""),
            "output_dir": str(input_data.get("output_dir") or ""),
            "selected_contract": _reconstruction_contract_prompt_view(
                input_data.get("selected_contract") or {}
            ),
            "decompile_files": _inline_decompile_sources(
                copy.deepcopy(input_data.get("decompile_files") or [])
            ),
            "reconstruction_control_flow_evidence": _control_flow_prompt_view(
                input_data.get("reconstruction_control_flow_evidence") or {}
            ),
            "reconstruction_semantic_evidence": _reconstruction_semantic_prompt_view(
                input_data.get("reconstruction_semantic_evidence") or {}
            ),
            "call_argument_count_evidence": _call_argument_count_prompt_view(
                input_data.get("call_argument_count_evidence") or {}
            ),
        }
        if input_data.get("recovery_mode"):
            view["recovery_mode"] = True
            view["recovery_hints"] = copy.deepcopy(input_data.get("recovery_hints") or {})
        return view

    if agent_id == "agent5_fuzzer_generator":
        view = {
            **version,
            "source_files": copy.deepcopy(input_data.get("source_files") or []),
            "entry_function": str(input_data.get("entry_function") or ""),
            "output_dir": str(input_data.get("output_dir") or ""),
        }
        model_path = str(input_data.get("firmware_state_model_path") or "")
        if model_path:
            view["firmware_state_model_path"] = model_path
        else:
            # Resume compatibility only. New runs must use the artifact path.
            model = input_data.get("firmware_state_model")
            if isinstance(model, dict) and model:
                view["firmware_state_model"] = _compact_firmware_state_model_for_prompt(model)
        if input_data.get("recovery_mode"):
            view["recovery_mode"] = True
            view["recovery_hints"] = copy.deepcopy(input_data.get("recovery_hints") or {})
        return view

    if agent_id == "agent6_compiler":
        view = {
            **version,
            "fuzzer_driver": str(input_data.get("fuzzer_driver") or ""),
            "source_files": copy.deepcopy(input_data.get("source_files") or []),
            "hook_runtime_sources": copy.deepcopy(input_data.get("hook_runtime_sources") or []),
            "output_dir": str(input_data.get("output_dir") or ""),
            "upstream_quality_guard": _agent6_quality_guard(input_data),
        }
        hook_report = str(input_data.get("hook_rewrite_report") or "")
        if hook_report:
            view["hook_rewrite_report"] = hook_report
        if input_data.get("recovery_mode"):
            view["recovery_mode"] = True
            view["recovery_hints"] = copy.deepcopy(input_data.get("recovery_hints") or {})
        return view

    # Future LLM agents must get an explicit projection rather than inheriting
    # the broad runtime state by default.
    return version


def execute_agent35_batches(
    config: Dict[str, Any],
    task_prompt: str,
    input_data: Dict[str, Any],
    agent_dir: Path,
    timeout_seconds: int,
    verbose: bool,
) -> Tuple[bool, Dict[str, Any], str]:
    candidates = input_data.get("analysis_candidates") if isinstance(input_data.get("analysis_candidates"), list) else []
    batch_size = max(1, _config_int("PIPELINE", "AGENT35_MAX_CANDIDATES_PER_BATCH", 20))
    max_prompt_chars = _config_int("PIPELINE", "CLAUDE_MAX_PROMPT_CHARS", 300000)
    if not candidates:
        return False, {"status": "failed", "error": "Agent3.5 received no analysis_candidates."}, ""

    batch_outputs: List[Dict[str, Any]] = []
    raw_parts: List[str] = []
    success_all = True
    batch_index = 0
    for start in range(0, len(candidates), batch_size):
        chunk = candidates[start:start + batch_size]
        batch_success, outputs, raws = execute_agent35_candidate_chunk(
            config,
            task_prompt,
            input_data,
            chunk,
            agent_dir,
            timeout_seconds,
            verbose,
            max_prompt_chars,
            batch_index,
        )
        success_all = success_all and batch_success
        batch_outputs.extend(outputs)
        raw_parts.extend(raws)
        batch_index += max(1, len(outputs))

    merged = merge_agent35_batch_outputs(batch_outputs)
    merged["batch_count"] = len(batch_outputs)
    merged["candidate_count"] = len(candidates)
    if not success_all and merged.get("status") == "success":
        merged["status"] = "failed"
    return success_all, merged, "\n\n".join(raw_parts)


def execute_agent35_candidate_chunk(
    config: Dict[str, Any],
    task_prompt: str,
    base_input: Dict[str, Any],
    candidates: List[Dict[str, Any]],
    agent_dir: Path,
    timeout_seconds: int,
    verbose: bool,
    max_prompt_chars: int,
    batch_index: int,
) -> Tuple[bool, List[Dict[str, Any]], List[str]]:
    batch_input = copy.deepcopy(base_input)
    batch_input["analysis_candidates"] = candidates
    summary = batch_input.get("candidate_summary") if isinstance(batch_input.get("candidate_summary"), dict) else {}
    summary.update({"batch_index": batch_index, "batch_candidate_count": len(candidates)})
    batch_input["candidate_summary"] = summary
    full_prompt, _ = build_claude_prompt(config, task_prompt, batch_input)
    if len(full_prompt) > max_prompt_chars and len(candidates) > 1:
        mid = max(1, len(candidates) // 2)
        left_ok, left_outputs, left_raw = execute_agent35_candidate_chunk(
            config, task_prompt, base_input, candidates[:mid], agent_dir, timeout_seconds, verbose, max_prompt_chars, batch_index
        )
        right_ok, right_outputs, right_raw = execute_agent35_candidate_chunk(
            config, task_prompt, base_input, candidates[mid:], agent_dir, timeout_seconds, verbose, max_prompt_chars, batch_index + len(left_outputs)
        )
        return left_ok and right_ok, left_outputs + right_outputs, left_raw + right_raw

    batch_dir = agent_dir / f"batch_{batch_index:03d}"
    batch_dir.mkdir(parents=True, exist_ok=True)
    success, output, raw = call_claude_agent(
        agent_config=config,
        task_prompt=task_prompt,
        input_data=batch_input,
        phase_dir=batch_dir,
        timeout_seconds=timeout_seconds,
        verbose=verbose,
    )
    if output:
        (batch_dir / "agent35_batch_output.json").write_text(
            json.dumps(output, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    return success, [output] if isinstance(output, dict) else [], [raw or ""]


def merge_agent35_batch_outputs(outputs: List[Dict[str, Any]]) -> Dict[str, Any]:
    enrichments: List[Dict[str, Any]] = []
    rankings_by_id: Dict[str, Dict[str, Any]] = {}
    top_ids: List[str] = []
    errors = []
    for output in outputs:
        if not isinstance(output, dict):
            continue
        if output.get("status") not in {"success", "skipped"} and output.get("error"):
            errors.append(str(output.get("error")))
        for item in output.get("semantic_enrichments") or []:
            if isinstance(item, dict):
                enrichments.append(item)
        for item in output.get("candidate_rankings") or []:
            if not isinstance(item, dict) or not item.get("contract_id"):
                continue
            cid = str(item["contract_id"])
            old = rankings_by_id.get(cid)
            if not old or int(item.get("score") or 0) > int(old.get("score") or 0):
                rankings_by_id[cid] = item
        for cid in output.get("top_k_contract_ids") or []:
            cid = str(cid)
            if cid and cid not in top_ids:
                top_ids.append(cid)

    rankings = list(rankings_by_id.values())
    rankings.sort(
        key=lambda item: (
            int(item.get("rank") or 10**9) if int(item.get("rank") or 0) > 0 else 10**9,
            -int(item.get("score") or 0),
            str(item.get("contract_id") or ""),
        )
    )
    for idx, item in enumerate(rankings, start=1):
        item["rank"] = idx
    if not top_ids:
        top_ids = [str(item.get("contract_id")) for item in rankings if item.get("recommended_for_reconstruction")]
    if not top_ids:
        top_ids = [str(item.get("contract_id")) for item in rankings]
    return {
        "status": "success" if not errors else "failed",
        "semantic_enrichments": enrichments,
        "candidate_rankings": rankings,
        "top_k_contract_ids": top_ids,
        "semantic_enrichment_summary": {
            "batch_outputs": len(outputs),
            "semantic_enrichments": len(enrichments),
            "candidate_rankings": len(rankings),
            "errors": errors,
        },
    }


def should_skip_agent(
    agent_id: str,
    config: Dict[str, Any],
    input_data: Dict[str, Any],
    state: Dict[str, Any],
) -> str:
    """Reject execution when required explicit artifacts are absent."""
    pipeline = load_pipeline_config()
    skip_cfg = pipeline.get("orchestration", {}).get("skip_on_empty_input", {})
    required_fields = skip_cfg.get(agent_id, [])
    missing = []
    for field in required_fields:
        value = input_data.get(field)
        if value in (None, "", [], {}):
            missing.append(field)
    if missing:
        return f"Skipping {agent_id}: missing required upstream artifacts: {', '.join(missing)}"

    required_schema_fields = config.get("input_schema", {}).get("required", [])
    schema_missing = [
        field for field in required_schema_fields
        if input_data.get(field) in (None, "", [], {})
    ]
    if schema_missing:
        return f"Skipping {agent_id}: missing required schema fields: {', '.join(schema_missing)}"

    if agent_id in {"agent7_seed_generator", "agent8_fuzzer_runner"}:
        contracts = state.get("semantic_contracts") or []
        if contracts and not any(c.get("quality", {}).get("campaign_eligible") for c in contracts):
            return f"Skipping {agent_id}: no campaign-eligible semantic contract remains."

    return ""


ALLOWED_AGENT_INPUT_FIELDS = {
    "agent1_entry_identifier": {
        "ida_export_dir",
        "full_analysis",
    },
    "agent2_sink_identifier": {
        "ida_export_dir",
    },
    "agent3_call_graph_slicer": {
        "entry_points",
        "sink_functions",
        "ida_export_dir",
        "max_output_slices",
        "agent3_max_paths_per_sink",
        "agent3_max_path_depth",
    },
    "agent35_semantic_analyst": {
        "analysis_candidates",
        "candidate_summary",
        "semantic_analysis_mode",
        "semantic_analysis_budget",
    },
    "agent4_decompiler": {
        "selected_contract",
        "decompile_files",
        "reconstruction_control_flow_evidence",
        "reconstruction_semantic_evidence",
        "call_argument_count_evidence",
        "ida_export_dir",
        "output_dir",
        "recovery_mode",
        "recovery_hints",
    },
    "agent45_state_modeler": {
        "source_files",
        "entry_function",
        "output_dir",
        "selected_contract",
    },
    "agent5_fuzzer_generator": {
        "source_files",
        "entry_function",
        "output_dir",
        "slice_groups",
        "selected_slice_id",
        "selected_contract",
        "selected_contract_id",
        "firmware_state_model_path",
        "firmware_state_model",
        "firmware_state_model_summary",
        "ida_export_dir",
        "recovery_mode",
        "recovery_hints",
    },
    "agent6_compiler": {
        "fuzzer_driver",
        "source_files",
        "hook_runtime_sources",
        "hook_rewrite_report",
        "hook_enforcement_status",
        "entry_function",
        "output_dir",
        "selected_contract_id",
        "inherited_fidelity",
        "semantic_gap",
        "campaign_eligible",
        "critical_semantic_stubs",
        "source_to_sink_complete",
        "source_to_sink_missing_helpers",
        "reconstruction_fidelity",
        "recovery_mode",
        "recovery_hints",
    },
    "agent7_seed_generator": {
        "source_files",
        "entry_function",
        "output_dir",
        "selected_contract",
        "selected_contract_id",
        "firmware_state_model_path",
        "firmware_state_model",
        "harness_seed_abi",
        "ai_seeds_per_slice",
        "max_ai_slices",
    },
    "agent8_fuzzer_runner": {
        "binary_path",
        "seed_dir",
        "output_dir",
        "firmware_state_model_path",
        "firmware_state_model",
        "campaign_eligible",
        "max_total_time",
        "max_parallel",
        "continue_on_crash",
        "max_crashes",
        "detect_leaks",
        "run_tasks",
    },
}


INTERNAL_AGENT_INPUT_FIELDS = {
    "agent35_semantic_analyst": {"slices", "semantic_contracts"},
    "agent4_decompiler": {"slices", "semantic_contracts"},
}


def _compact_firmware_state_model_for_prompt(model: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only harness/runtime-relevant state fields for prompt-facing inputs."""
    if not isinstance(model, dict):
        return {}
    keep = {
        "contract_id",
        "entry",
        "sink",
        "environment_variables",
        "filesystem_fixtures",
        "path_remaps",
        "filesystem_sandbox_policy",
        "input_channels",
        "vulnerability_model",
        "sink_observation",
        "reset_policy",
        "warnings",
    }
    compact = {key: copy.deepcopy(model.get(key)) for key in keep if key in model}
    evidence = model.get("evidence") if isinstance(model.get("evidence"), dict) else {}
    if evidence:
        compact["evidence"] = {
            key: evidence.get(key)
            for key in ("input_channel", "semantic_obligation_count")
            if key in evidence
        }
    return compact


def _firmware_state_model_summary(model: Dict[str, Any], model_path: str = "") -> Dict[str, Any]:
    if not isinstance(model, dict):
        return {"path": model_path} if model_path else {}
    return {
        "path": model_path,
        "contract_id": str(model.get("contract_id") or ""),
        "environment_variable_count": len(model.get("environment_variables") or []),
        "filesystem_fixture_count": len(model.get("filesystem_fixtures") or []),
        "path_remap_count": len(model.get("path_remaps") or []),
        "input_channel_count": len(model.get("input_channels") or []),
        "sink_observation_count": len(model.get("sink_observation") or []),
        "filesystem_sandbox_enabled": bool(
            (model.get("filesystem_sandbox_policy") or {}).get("enabled")
            if isinstance(model.get("filesystem_sandbox_policy"), dict)
            else False
        ),
    }


def _selected_contract_from_state_or_input(input_data: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    selected = input_data.get("selected_contract")
    if isinstance(selected, dict) and selected.get("contract_id"):
        return selected
    contracts = state.get("semantic_contracts") if isinstance(state.get("semantic_contracts"), list) else []
    for contract in contracts:
        if isinstance(contract, dict) and contract.get("contract_id"):
            return contract
    return {}


def prune_agent_input(agent_id: str, input_data: Dict[str, Any]) -> Dict[str, Any]:
    allowed = ALLOWED_AGENT_INPUT_FIELDS.get(agent_id)
    if not allowed:
        return input_data
    return {key: value for key, value in input_data.items() if key in allowed}


_C_LABEL_RE = re.compile(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:\s*(?:/\*.*?\*/\s*)?(?=$|[^\n])")
_C_GOTO_RE = re.compile(r"\bgoto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
_C_BLOCK_TERMINATOR_RE = re.compile(r"\b(?:goto\s+[A-Za-z_][A-Za-z0-9_]*|return\b[^;]*|break\s*)\s*;")
_C_ASSIGNMENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(0|-1|NULL|nullptr)\s*;")
_C_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _strip_c_label_candidates(text: str) -> Tuple[List[Dict[str, Any]], str]:
    masked = _mask_c_comments_and_strings(text)
    labels: List[Dict[str, Any]] = []
    for match in _C_LABEL_RE.finditer(masked):
        name = match.group(1)
        if name in {"case", "default"}:
            continue
        labels.append({"label": name, "start": match.start(), "end": match.end()})
    return labels, masked


def _classify_label_block(label: str, block: str) -> str:
    lowered = block.lower()
    if any(token in lowered for token in ("free", "sobj_del", "return", "cleanup")):
        return "cleanup_label"
    if any(token in lowered for token in ("error", "failed", "strcpy", "result", "-1")):
        return "error_label"
    if any(token in lowered for token in ("strcmp", "switch", "action", "case")):
        return "dispatch_label"
    if any(token in lowered for token in ("while", "for", "break", "continue")):
        return "loop_label"
    if label.upper().startswith("LABEL_"):
        return "unknown_label"
    return "named_label"


def _extract_label_block(text: str, masked: str, label_item: Dict[str, Any], labels: List[Dict[str, Any]]) -> str:
    start = int(label_item["start"])
    later_labels = [int(item["start"]) for item in labels if int(item["start"]) > start]
    next_label = min(later_labels) if later_labels else len(text)
    terminator = _C_BLOCK_TERMINATOR_RE.search(masked, int(label_item["end"]), next_label)
    end = terminator.end() if terminator else next_label
    return text[start:end].strip()


def collect_reconstruction_control_flow_evidence(decompile_files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Collect decompiler-style label/goto evidence for Agent4 reconstruction."""
    functions: List[Dict[str, Any]] = []
    total_required_blocks = 0
    for item in decompile_files or []:
        path = Path(str(item.get("path") or "")).expanduser()
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        labels, masked = _strip_c_label_candidates(text)
        label_map = {str(label["label"]): label for label in labels}
        label_defs = sorted(label_map)
        goto_targets = list(dict.fromkeys(_C_GOTO_RE.findall(masked)))
        missing = sorted(target for target in goto_targets if target not in label_map)

        required: Dict[str, Dict[str, Any]] = {}
        worklist = list(goto_targets)
        while worklist:
            label = worklist.pop(0)
            if label in required or label not in label_map:
                continue
            block = _extract_label_block(text, masked, label_map[label], labels)
            block_gotos = list(dict.fromkeys(_C_GOTO_RE.findall(_mask_c_comments_and_strings(block))))
            block_type = _classify_label_block(label, block)
            block_masked = _mask_c_comments_and_strings(block)
            if block_type in {"error_label", "cleanup_label"}:
                assignments = [
                    {"variable": m.group(1), "value": m.group(2), "statement": m.group(0)}
                    for m in _C_ASSIGNMENT_RE.finditer(block_masked)
                ]
                calls = [
                    name for name in dict.fromkeys(_C_CALL_RE.findall(block_masked))
                    if name not in {"if", "while", "for", "switch", "return", "sizeof"}
                ]
            else:
                assignments = []
                calls = []
            required[label] = {
                "label": label,
                "block_type": block_type,
                "block": block[:2000],
                "block_sha1": hashlib.sha1(block.encode("utf-8", errors="replace")).hexdigest(),
                "goto_targets": block_gotos,
                "key_assignments": assignments,
                "key_calls": calls,
            }
            for target in block_gotos:
                if target not in required and target not in worklist:
                    worklist.append(target)

        total_required_blocks += len(required)
        functions.append(
            {
                "function": str(item.get("function") or ""),
                "addr": str(item.get("addr") or ""),
                "role": str(item.get("role") or ""),
                "path": str(path),
                "label_definitions": label_defs,
                "goto_targets": goto_targets,
                "missing_labels_in_original": missing,
                "required_label_blocks": list(required.values()),
            }
        )
    return {
        "version": 1,
        "collector": "decompiler_label_goto_closure",
        "function_count": len(functions),
        "required_label_block_count": total_required_blocks,
        "functions": functions,
    }


_PRINTF_SPEC_RE = re.compile(
    r"%(?!%)(?:[-+ #0']*)?(?:\*|\d+)?(?:\.(?:\*|\d+))?(?:hh|h|ll|l|j|z|t|L)?[diuoxXfFeEgGaAcspn]"
)


def _split_c_call_args(args_text: str) -> List[str]:
    args: List[str] = []
    current: List[str] = []
    depth = 0
    quote = ""
    escape = False
    for ch in args_text:
        if quote:
            current.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = ""
            continue
        if ch in {'"', "'"}:
            quote = ch
            current.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            arg = "".join(current).strip()
            if arg:
                args.append(arg)
            current = []
        else:
            current.append(ch)
    arg = "".join(current).strip()
    if arg:
        args.append(arg)
    return args


def _printf_placeholder_count(format_text: str) -> int:
    return len(_PRINTF_SPEC_RE.findall(format_text or ""))


def _format_assignments(text: str) -> Dict[str, str]:
    assignments: Dict[str, str] = {}
    for match in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*%(?:[^"\\]|\\.)*)"\s*;', text):
        assignments[match.group(1)] = match.group(2)
    return assignments


def _getenv_sources(text: str, function: str) -> List[Dict[str, Any]]:
    sources = []
    for match in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*getenv\s*\(\s*"([^"]+)"\s*\)', text):
        sources.append(
            {
                "function": function,
                "variable": match.group(1),
                "api": "getenv",
                "name": match.group(2),
                "statement": match.group(0),
            }
        )
    return sources


def _bounded_line_window(text: str, start: int, end: int, radius: int = 240) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return text[left:right].strip()


def _read_text_lossy(path: Path, limit: int = 240000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _normalize_function_addr(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        return f"{int(raw, 16):X}" if raw.lower().startswith("0x") else f"{int(raw):X}"
    except ValueError:
        return raw.upper().replace("0X", "")


def _decompile_records(decompile_files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for item in decompile_files or []:
        if not isinstance(item, dict):
            continue
        path = Path(str(item.get("path") or "")).expanduser()
        if not path.exists() or not path.is_file():
            continue
        function = str(item.get("function") or path.stem).strip()
        records.append(
            {
                "function": function,
                "addr": str(item.get("addr") or ""),
                "addr_key": _normalize_function_addr(item.get("addr") or path.stem),
                "role": str(item.get("role") or ""),
                "path": str(path),
                "text": _read_text_lossy(path),
            }
        )
    return records


def _parse_function_signature(text: str, function: str) -> Dict[str, Any]:
    """Best-effort decompiler-style function signature parser."""
    if not function:
        return {}
    # Prefer the actual definition line over prototypes.
    pattern = re.compile(
        rf"(?m)^[\w\s\*_\(\),]*?\b{re.escape(function)}\s*\((.*?)\)\s*\{{",
        re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        pattern = re.compile(
            rf"(?m)^[\w\s\*_\(\),]*?\b{re.escape(function)}\s*\((.*?)\)\s*;",
            re.DOTALL,
        )
        match = pattern.search(text)
    if not match:
        return {}
    params_text = re.sub(r"\s+", " ", match.group(1).strip())
    if not params_text or params_text == "void":
        params: List[str] = []
    else:
        params = _split_c_call_args(params_text)
    variadic = any(param.strip() == "..." for param in params)
    formal_params = [param for param in params if param.strip() != "..."]
    names: List[str] = []
    for param in formal_params:
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", param)
        if tokens:
            candidate = tokens[-1]
            if candidate not in {"char", "int", "void", "long", "short", "const", "unsigned", "signed"}:
                names.append(candidate)
    body = text[match.end() :]
    used_names = [name for name in names if re.search(rf"\b{re.escape(name)}\b", body)]
    return {
        "signature": f"{function}({params_text})",
        "formal_arg_count": len(formal_params),
        "formal_arg_names": names,
        "used_formal_arg_names": used_names,
        "used_formal_arg_count": len(used_names),
        "variadic": variadic,
    }


def _resolve_asm_path(record: Dict[str, Any], ida_export_dir: Any) -> Optional[Path]:
    candidates: List[Path] = []
    addr_key = _normalize_function_addr(record.get("addr") or record.get("addr_key"))
    decompile_path = Path(str(record.get("path") or "")).expanduser()
    if addr_key:
        if ida_export_dir:
            candidates.append(Path(str(ida_export_dir)).expanduser() / "disassembly" / f"{addr_key}.asm")
        if decompile_path.parent.name == "decompile":
            candidates.append(decompile_path.parent.parent / "disassembly" / f"{addr_key}.asm")
        candidates.append(decompile_path.with_name(f"{addr_key}.asm"))
    candidates.append(decompile_path.with_suffix(".asm"))
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return candidate
    return None


def _mips_register_arg_index(register: str) -> Optional[int]:
    reg = register.strip().lower().lstrip("$")
    if reg in {"a0", "4"}:
        return 0
    if reg in {"a1", "5"}:
        return 1
    if reg in {"a2", "6"}:
        return 2
    if reg in {"a3", "7"}:
        return 3
    return None


def _infer_mips_call_arguments_from_asm(
    asm_text: str,
    caller: str,
    callee: str,
    callee_addr: str,
) -> List[Dict[str, Any]]:
    if not asm_text.strip() or ".extern" in asm_text and len(asm_text.splitlines()) < 20:
        return []
    callee_tokens = [token for token in {callee, callee_addr, callee_addr.lower(), f"0x{callee_addr}".lower()} if token]
    lines = asm_text.splitlines()
    findings: List[Dict[str, Any]] = []
    for index, line in enumerate(lines):
        line_l = line.lower()
        is_direct = bool(re.search(r"\b(?:jal|bal)\b", line_l)) and any(
            token.lower() in line_l for token in callee_tokens
        )
        is_indirect = bool(re.search(r"\bjalr\b", line_l))
        if not is_direct and not is_indirect:
            continue
        window_lines = lines[max(0, index - 14) : min(len(lines), index + 2)]
        register_args: Dict[int, str] = {}
        stack_slots: Dict[int, str] = {}
        for window_line in window_lines:
            register_match = re.search(
                r"\b(?:move|li|la|lw|lui|ori|addiu|addu|subu|daddu|daddiu)\s+\$?([aA][0-3]|[4-7])\b",
                window_line,
            )
            if register_match:
                arg_index = _mips_register_arg_index(register_match.group(1))
                if arg_index is not None:
                    register_args[arg_index] = window_line.strip()
            stack_match = re.search(
                r"\bsw\s+\$?[^,]+,\s*(0x[0-9a-fA-F]+|\d+)\(\$?sp\)",
                window_line,
            )
            if stack_match:
                try:
                    offset = int(stack_match.group(1), 16 if stack_match.group(1).lower().startswith("0x") else 10)
                except ValueError:
                    continue
                if offset >= 0x10 and offset % 4 == 0:
                    stack_slots[offset] = window_line.strip()
        max_register_arg = max(register_args) + 1 if register_args else 0
        max_stack_arg = 0
        if stack_slots:
            max_stack_arg = max(((offset - 0x10) // 4) + 5 for offset in stack_slots)
        min_count = max(max_register_arg, max_stack_arg)
        findings.append(
            {
                "caller": caller,
                "callee": callee if is_direct else "<indirect>",
                "call_instruction": line.strip(),
                "asm_min_arg_count": min_count,
                "register_args": [f"a{idx}" for idx in sorted(register_args)],
                "stack_args": [f"sp+0x{offset:X}" for offset in sorted(stack_slots)],
                "confidence": "high" if is_direct and min_count else ("medium" if is_direct else "low"),
                "asm_status": "available",
                "snippet": "\n".join(window_lines).strip()[:1200],
                "unresolved_indirect_call": bool(is_indirect and not is_direct),
            }
        )
    return findings


def collect_call_argument_count_evidence(
    decompile_files: List[Dict[str, Any]],
    selected_contract: Dict[str, Any],
    ida_export_dir: Any = "",
) -> Dict[str, Any]:
    """Infer high-risk function call argument count gaps from decompile + optional MIPS asm."""
    records = _decompile_records(decompile_files)
    texts = {record["function"]: record["text"] for record in records if record.get("function")}
    sources_by_function: Dict[str, List[Dict[str, Any]]] = {
        function: _getenv_sources(text, function) for function, text in texts.items()
    }
    format_assignments_by_function = {
        function: _format_assignments(text) for function, text in texts.items()
    }
    callee_signature_findings: List[Dict[str, Any]] = []
    callee_info: Dict[str, Dict[str, Any]] = {}
    for record in records:
        function = record["function"]
        text = record["text"]
        signature = _parse_function_signature(text, function)
        body_signals = {
            "uses_va_start": "va_start" in text,
            "uses_va_arg": "va_arg" in text,
            "uses_vsnprintf": "vsnprintf" in text,
            "uses_system": bool(re.search(r"\bsystem\s*\(", text)),
            "uses_exec_family": bool(re.search(r"\b(?:execl|execlp|execle|execv|execvp|execve)\s*\(", text)),
            "uses_syslog": bool(re.search(r"\b(?:syslog|vsyslog)\s*\(", text)),
        }
        info = {
            "function": function,
            "addr": record.get("addr", ""),
            **signature,
            **body_signals,
        }
        if signature and signature.get("formal_arg_count", 0) > signature.get("used_formal_arg_count", 0):
            info["diagnostic"] = "callee_signature_body_mismatch"
        callee_info[function] = info
        callee_signature_findings.append({k: v for k, v in info.items() if v not in (None, "", [], {})})

    call_path_symbols: set[str] = set()
    if isinstance(selected_contract, dict):
        for item in selected_contract.get("call_path") or []:
            if isinstance(item, dict):
                symbol = str(item.get("function") or item.get("name") or "").strip()
            else:
                symbol = str(item or "").strip()
            if symbol:
                call_path_symbols.add(symbol)
    sink = selected_contract.get("sink") if isinstance(selected_contract.get("sink"), dict) else {}
    sink_names = {
        str(sink.get("function") or sink.get("name") or sink.get("wrapped_sink") or "").strip(),
        str(sink.get("effective_sink") or "").strip(),
    }
    relevant_callees = {name for name in set(callee_info) | call_path_symbols | sink_names if name}

    asm_argument_findings: List[Dict[str, Any]] = []
    asm_by_pair: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for caller_record in records:
        asm_path = _resolve_asm_path(caller_record, ida_export_dir)
        if not asm_path:
            asm_argument_findings.append(
                {
                    "caller": caller_record["function"],
                    "asm_status": "unavailable",
                    "reason": "missing_disassembly_file",
                }
            )
            continue
        asm_text = _read_text_lossy(asm_path)
        if ".extern" in asm_text and len(asm_text.splitlines()) < 20:
            asm_argument_findings.append(
                {
                    "caller": caller_record["function"],
                    "asm_status": "unavailable",
                    "reason": "extern_fallback_only",
                    "path": str(asm_path),
                }
            )
            continue
        caller_findings: List[Dict[str, Any]] = []
        for callee, info in callee_info.items():
            if callee == caller_record["function"]:
                continue
            pair_findings = _infer_mips_call_arguments_from_asm(
                asm_text,
                caller_record["function"],
                callee,
                _normalize_function_addr(info.get("addr")),
            )
            for finding in pair_findings:
                if finding.get("callee") == callee:
                    asm_by_pair.setdefault((caller_record["function"], callee), []).append(finding)
                caller_findings.append(finding)
        if caller_findings:
            asm_argument_findings.extend(caller_findings[:12])
        else:
            asm_argument_findings.append(
                {
                    "caller": caller_record["function"],
                    "asm_status": "available",
                    "reason": "no_relevant_direct_call_found",
                    "path": str(asm_path),
                }
            )

    callsite_findings: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    for function, text in texts.items():
        format_assignments = format_assignments_by_function.get(function) or {}
        for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;\n]*)\)\s*;", text):
            callee = match.group(1)
            if callee not in relevant_callees and callee not in callee_info:
                continue
            args = _split_c_call_args(match.group(2))
            if not args:
                continue
            info = callee_info.get(callee, {})
            fixed_required = 0
            required_sources: List[Dict[str, Any]] = []
            if info.get("uses_va_start") or info.get("variadic"):
                fixed_required = 1
            format_arg = args[0].strip() if args else ""
            format_text = ""
            if format_arg in format_assignments:
                format_text = format_assignments[format_arg]
            elif len(format_arg) >= 2 and format_arg[0] == '"' and format_arg[-1] == '"':
                format_text = format_arg.strip('"')
            placeholder_count = _printf_placeholder_count(format_text)
            format_required = (fixed_required + placeholder_count) if placeholder_count and (info.get("uses_va_start") or info.get("variadic")) else 0
            if format_required:
                required_sources.append(
                    {
                        "source": "format_placeholder_required",
                        "required_arg_count": format_required,
                        "format_argument": format_arg,
                        "format_placeholder_count": placeholder_count,
                    }
                )
            asm_required = 0
            pair_asm = asm_by_pair.get((function, callee), [])
            if pair_asm:
                asm_required = max(int(item.get("asm_min_arg_count") or 0) for item in pair_asm)
                if asm_required:
                    required_sources.append({"source": "mips_o32_asm", "required_arg_count": asm_required})
            body_required = 0
            if info.get("uses_va_arg") and fixed_required:
                # va_arg usage proves at least one hidden vararg beyond the fixed format parameter.
                body_required = max(body_required, fixed_required + 1)
            if info.get("used_formal_arg_count"):
                body_required = max(body_required, int(info.get("used_formal_arg_count") or 0))
            if body_required:
                required_sources.append({"source": "callee_body_formal_or_vararg_use", "required_arg_count": body_required})
            required_arg_count = max([0, format_required, asm_required, body_required])
            finding = {
                "function": function,
                "callee": callee,
                "call": match.group(0),
                "visible_decompile_arg_count": len(args),
                "arguments": args[:8],
                "required_arg_count": required_arg_count,
                "required_sources": required_sources,
                "format_argument": format_arg if format_text else "",
                "format_string": format_text,
                "format_placeholder_count": placeholder_count,
                "source_variables": [source["variable"] for source in sources_by_function.get(function, [])],
                "source_names": [source["name"] for source in sources_by_function.get(function, [])],
                "snippet": _bounded_line_window(text, match.start(), match.end()),
            }
            finding = {key: value for key, value in finding.items() if value not in (None, "", [], {})}
            callsite_findings.append(finding)
            if required_arg_count and required_arg_count > len(args):
                unresolved.append(
                    {
                        "kind": "decompiled_callsite_argument_count_incomplete",
                        "function": function,
                        "callee": callee,
                        "call": match.group(0),
                        "visible_decompile_arg_count": len(args),
                        "required_arg_count": required_arg_count,
                        "required_sources": required_sources,
                        "affects_source_to_sink_argument": bool(callee in call_path_symbols or info.get("uses_system") or info.get("uses_exec_family")),
                        "format_argument": format_arg if format_text else "",
                        "format_string": format_text,
                        "format_placeholder_count": placeholder_count,
                        "source_variables": [source["variable"] for source in sources_by_function.get(function, [])],
                        "source_names": [source["name"] for source in sources_by_function.get(function, [])],
                    }
                )

    indirect_risks = [
        {
            "kind": "indirect_call_argument_count_unresolved",
            "function": item.get("caller"),
            "callee": "<indirect>",
            "call_instruction": item.get("call_instruction"),
            "required_arg_count": int(item.get("asm_min_arg_count") or 0),
            "affects_source_to_sink_argument": bool(item.get("caller") in call_path_symbols),
        }
        for item in asm_argument_findings
        if isinstance(item, dict) and item.get("unresolved_indirect_call")
        and item.get("caller") in call_path_symbols
    ][:8]
    unresolved.extend(indirect_risks)
    evidence = {
        "version": 1,
        "collector": "call_argument_count_inference",
        "callsite_findings": callsite_findings[:32],
        "callee_signature_findings": callee_signature_findings[:24],
        "asm_argument_findings": asm_argument_findings[:32],
        "unresolved_argument_count_risks": unresolved[:24],
    }
    return {key: value for key, value in evidence.items() if value not in (None, "", [], {})}


def _varargs_suspicion_from_argument_count_evidence(evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
    result: List[Dict[str, Any]] = []
    for risk in evidence.get("unresolved_argument_count_risks") or []:
        if not isinstance(risk, dict):
            continue
        if not risk.get("format_placeholder_count"):
            continue
        visible = int(risk.get("visible_decompile_arg_count") or 0)
        result.append(
            {
                "kind": "decompiled_varargs_callsite_suspicious",
                "function": risk.get("function", ""),
                "callee": risk.get("callee", ""),
                "call": risk.get("call", ""),
                "format_argument": risk.get("format_argument", ""),
                "format_string": risk.get("format_string", ""),
                "format_placeholder_count": risk.get("format_placeholder_count", 0),
                "visible_vararg_count": max(0, visible - 1),
                "source_variables": risk.get("source_variables", []),
                "source_names": risk.get("source_names", []),
            }
        )
    return result


def collect_reconstruction_semantic_evidence(
    decompile_files: List[Dict[str, Any]],
    selected_contract: Dict[str, Any],
    call_argument_count_evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Collect compact semantic/dataflow facts Agent4 needs after prompt minimization."""
    texts: Dict[str, str] = {}
    for item in decompile_files or []:
        if not isinstance(item, dict):
            continue
        path = Path(str(item.get("path") or "")).expanduser()
        if not path.exists() or not path.is_file():
            continue
        function = str(item.get("function") or path.stem)
        texts[function] = path.read_text(encoding="utf-8", errors="replace")

    sources: List[Dict[str, Any]] = []
    wrappers: Dict[str, Dict[str, Any]] = {}
    format_assignments_by_function: Dict[str, Dict[str, str]] = {}
    for function, text in texts.items():
        sources.extend(_getenv_sources(text, function))
        format_assignments_by_function[function] = _format_assignments(text)
        header = text[: max(0, text.find("{"))] if "{" in text else text[:300]
        is_variadic_signature = "..." in header
        has_varargs_chain = "va_start" in text and "vsnprintf" in text and re.search(r"\bsystem\s*\(", text)
        if is_variadic_signature or has_varargs_chain:
            wrappers[function] = {
                "function": function,
                "variadic_signature": bool(is_variadic_signature),
                "uses_va_start": "va_start" in text,
                "uses_vsnprintf": "vsnprintf" in text,
                "calls_system": bool(re.search(r"\bsystem\s*\(", text)),
            }

    suspicious_calls: List[Dict[str, Any]] = []
    wrapper_names = set(wrappers)
    for function, text in texts.items():
        format_assignments = format_assignments_by_function.get(function) or {}
        for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;\n]*)\)\s*;", text):
            callee = match.group(1)
            if callee not in wrapper_names:
                continue
            args = _split_c_call_args(match.group(2))
            if not args:
                continue
            format_arg = args[0].strip()
            format_text = ""
            if format_arg in format_assignments:
                format_text = format_assignments[format_arg]
            elif len(format_arg) >= 2 and format_arg[0] == '"' and format_arg[-1] == '"':
                format_text = format_arg.strip('"')
            placeholder_count = _printf_placeholder_count(format_text)
            visible_vararg_count = max(0, len(args) - 1)
            if placeholder_count > visible_vararg_count:
                suspicious_calls.append(
                    {
                        "kind": "decompiled_varargs_callsite_suspicious",
                        "function": function,
                        "callee": callee,
                        "call": match.group(0),
                        "format_argument": format_arg,
                        "format_string": format_text,
                        "format_placeholder_count": placeholder_count,
                        "visible_vararg_count": visible_vararg_count,
                        "source_variables": [source["variable"] for source in sources if source.get("function") == function],
                        "source_names": [source["name"] for source in sources if source.get("function") == function],
                        "snippet": _bounded_line_window(text, match.start(), match.end()),
                    }
                )
    if isinstance(call_argument_count_evidence, dict):
        seen_keys = {
            (e.get("function"), e.get("callee"), e.get("format_string"))
            for e in suspicious_calls
        }
        for item in _varargs_suspicion_from_argument_count_evidence(call_argument_count_evidence):
            key = (item.get("function"), item.get("callee"), item.get("format_string"))
            if key not in seen_keys:
                seen_keys.add(key)
                suspicious_calls.append(item)

    likelihood = selected_contract.get("vulnerability_likelihood") if isinstance(selected_contract.get("vulnerability_likelihood"), dict) else {}
    hypothesis = selected_contract.get("input_dependency_hypothesis") if isinstance(selected_contract.get("input_dependency_hypothesis"), dict) else {}
    sink = selected_contract.get("sink") if isinstance(selected_contract.get("sink"), dict) else {}
    positive_evidence = [str(item) for item in likelihood.get("positive_evidence") or [] if str(item).strip()][:8]
    expected_source_influence = [
        str(item)
        for item in (
            likelihood.get("positive_evidence")
            or hypothesis.get("evidence")
            or hypothesis.get("chain")
            or []
        )
        if str(item).strip()
    ][:8]
    evidence = {
        "version": 1,
        "collector": "agent4_compact_semantic_dataflow",
        "sources": sources[:16],
        "variadic_wrappers": list(wrappers.values())[:8],
        "varargs_dataflow_suspicion": suspicious_calls[:16],
        "expected_sink_chain": copy.deepcopy(selected_contract.get("call_path") or []),
        "vulnerability_classes": copy.deepcopy(sink.get("vulnerability_classes") or []),
        "positive_evidence": positive_evidence,
        "negative_evidence": [str(item) for item in likelihood.get("negative_evidence") or [] if str(item).strip()][:8],
    }
    # Omit expected_source_influence when it duplicates positive_evidence
    if expected_source_influence and expected_source_influence != positive_evidence:
        evidence["expected_source_influence"] = expected_source_influence
    if hypothesis.get("explanation"):
        evidence["input_dependency_explanation"] = str(hypothesis.get("explanation"))[:1200]
    if hypothesis.get("gap"):
        evidence["input_dependency_gap"] = str(hypothesis.get("gap"))[:600]
    return {key: value for key, value in evidence.items() if value not in (None, "", [], {})}


def _compact_agent3_entries(entries: Any) -> List[Dict[str, Any]]:
    result = []
    for entry in entries or []:
        compact = _compact_nonempty(
            entry,
            ("name", "address", "receiver", "reason", "is_low_priority"),
        )
        if compact.get("name"):
            result.append(compact)
    return result


def _compact_agent3_sinks(sinks: Any) -> List[Dict[str, Any]]:
    result = []
    for sink in sinks or []:
        compact = _compact_nonempty(
            sink,
            (
                "name",
                "address",
                "addr",
                "category",
                "danger_level",
                "vulnerability_classes",
                "wrapped_sink",
            ),
        )
        if compact.get("name"):
            result.append(compact)
    return result


def _state_contract_view(contract: Dict[str, Any]) -> Dict[str, Any]:
    """Project the contract to fields used by deterministic state synthesis."""
    if not isinstance(contract, dict):
        return {}
    sink = _compact_named_endpoint(
        contract.get("sink"),
        (
            "name",
            "function",
            "address",
            "addr",
            "category",
            "danger_level",
            "vulnerability_classes",
            "observation_policy",
            "evidence_requirements",
            "harness_guidance",
            "seed_tags",
            "wrapped_sink",
        ),
    )
    path_functions = []
    for raw in contract.get("call_path") or []:
        name = str(raw.get("name") if isinstance(raw, dict) else raw or "").strip()
        if name and name not in path_functions:
            path_functions.append(name)
    return {
        key: value
        for key, value in {
            "contract_id": str(contract.get("contract_id") or ""),
            "entry": _compact_named_endpoint(contract.get("entry"), ("name", "address", "receiver")),
            "sink": sink,
            "call_path": path_functions,
            "semantic_obligations": [
                _compact_nonempty(item, ("function", "role", "obligation"))
                for item in contract.get("semantic_obligations") or []
                if isinstance(item, dict)
            ],
            "input_channel": _compact_nonempty(contract.get("input_channel"), ("kind", "delivery", "receiver")),
            "state_dependencies": copy.deepcopy(contract.get("state_dependencies") or []),
        }.items()
        if value not in (None, "", [], {})
    }


def _seed_contract_view(contract: Dict[str, Any]) -> Dict[str, Any]:
    """Project contract facts required by deterministic/LLM seed generation."""
    if not isinstance(contract, dict):
        return {}
    likelihood = contract.get("vulnerability_likelihood")
    likelihood = likelihood if isinstance(likelihood, dict) else {}
    return {
        key: value
        for key, value in {
            "contract_id": str(contract.get("contract_id") or ""),
            "entry": _compact_named_endpoint(contract.get("entry"), ("name", "address", "receiver")),
            "sink": _compact_named_endpoint(
                contract.get("sink"),
                (
                    "name",
                    "function",
                    "category",
                    "vulnerability_classes",
                    "evidence_requirements",
                    "wrapped_sink",
                ),
            ),
            "call_path": copy.deepcopy(contract.get("call_path") or []),
            "input_channel": _compact_nonempty(contract.get("input_channel"), ("kind", "delivery", "receiver")),
            "input_dependency_hypothesis": _compact_nonempty(
                contract.get("input_dependency_hypothesis"),
                ("summary", "chain", "evidence", "confidence", "guards", "transformations", "sink_argument_expression"),
            ),
            "vulnerability_likelihood": _compact_nonempty(
                likelihood,
                ("positive_evidence", "negative_evidence", "missing_evidence", "label", "score"),
            ),
        }.items()
        if value not in (None, "", [], {})
    }


def build_agent_input_view(agent_id: str, input_data: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """Convert broad collected state into the minimal input view for an agent."""
    if agent_id == "agent3_call_graph_slicer":
        filter_agent3_overlapping_sinks(input_data)
        input_data["entry_points"] = _compact_agent3_entries(input_data.get("entry_points"))
        input_data["sink_functions"] = _compact_agent3_sinks(input_data.get("sink_functions"))
        input_data.pop("filtered_sink_functions", None)
        return prune_agent_input(agent_id, input_data)

    if agent_id == "agent35_semantic_analyst":
        prepare_semantic_analyst_input(input_data, state)
        return prune_agent_input(agent_id, input_data)

    if agent_id == "agent4_decompiler":
        narrow_reconstruction_scope(
            input_data,
            max_contracts=max(1, int(state.get("max_reconstruction_contracts", 1))),
        )
        selected = input_data.get("selected_contract")
        if isinstance(selected, dict):
            input_data["selected_contract"] = compact_contract_for_prompt(selected)
            input_data["selected_slice_id"] = str(
                selected.get("selected_slice_id")
                or selected.get("slice_id")
                or input_data.get("selected_slice_id")
                or ""
            )
        input_data["reconstruction_control_flow_evidence"] = collect_reconstruction_control_flow_evidence(
            input_data.get("decompile_files") or []
        )
        input_data["call_argument_count_evidence"] = collect_call_argument_count_evidence(
            input_data.get("decompile_files") or [],
            input_data.get("selected_contract") or {},
            input_data.get("ida_export_dir") or "",
        )
        input_data["reconstruction_semantic_evidence"] = collect_reconstruction_semantic_evidence(
            input_data.get("decompile_files") or [],
            input_data.get("selected_contract") or {},
            input_data.get("call_argument_count_evidence") or {},
        )
        return prune_agent_input(agent_id, input_data)

    selected = _selected_contract_from_state_or_input(input_data, state)
    if selected and agent_id == "agent45_state_modeler":
        input_data["selected_contract"] = _state_contract_view(selected)
        input_data["selected_contract_id"] = str(selected.get("contract_id") or "")
    elif selected and agent_id == "agent7_seed_generator":
        input_data["selected_contract"] = _seed_contract_view(selected)
        input_data["selected_contract_id"] = str(selected.get("contract_id") or "")
    elif selected and agent_id == "agent5_fuzzer_generator":
        # The full contract is runner-only context for deterministic hook
        # enforcement; build_llm_input_view intentionally omits it.
        input_data["selected_contract"] = compact_contract_for_prompt(selected)
        input_data["selected_contract_id"] = str(selected.get("contract_id") or "")
    elif selected and agent_id == "agent6_compiler":
        input_data["selected_contract_id"] = str(selected.get("contract_id") or "")

    model_path = str(input_data.get("firmware_state_model_path") or "")
    model = resolve_firmware_state_model(input_data, state)
    if model_path:
        input_data["firmware_state_model_path"] = model_path
    elif isinstance(input_data.get("firmware_state_model_path"), str):
        input_data["firmware_state_model_path"] = str(input_data.get("firmware_state_model_path") or "")
    if model:
        input_data["firmware_state_model_summary"] = _firmware_state_model_summary(model, model_path)
        if agent_id == "agent5_fuzzer_generator":
            input_data["firmware_state_model"] = _compact_firmware_state_model_for_prompt(model)
        elif agent_id in {"agent7_seed_generator", "agent8_fuzzer_runner"}:
            # Legacy resume compatibility only: new checkpoints should pass the path.
            if not model_path and "firmware_state_model" in input_data:
                input_data["firmware_state_model"] = _compact_firmware_state_model_for_prompt(model)
            else:
                input_data.pop("firmware_state_model", None)

    if agent_id == "agent8_fuzzer_runner":
        input_data.pop("firmware_state_model_summary", None)
        input_data.pop("inherited_fidelity", None)

    normalize_path_inputs(input_data, state)
    return prune_agent_input(agent_id, input_data)


def build_agent_input(agent_id: str, config: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """Build the effective input dict for an agent from completed state.

    Upstream outputs are first collected broadly for compatibility with older
    checkpoints, then reduced to an explicit per-agent view.
    """
    input_data: Dict[str, Any] = {}
    input_props = config.get("input_schema", {}).get("properties", {})

    # 1. Global inputs from pipeline state
    global_map = {
        "ida_export_dir": state.get("ida_export_dir", ""),
        "target_binary": state.get("target_binary", ""),
        "output_dir": state.get("output_dir", "./pipeline_output"),
        "semantic_analysis_mode": state.get("semantic_analysis_mode", "llm"),
        "semantic_analysis_budget": state.get("semantic_analysis_budget", 20),
        "max_output_slices": state.get("max_output_slices", 0),
        "agent3_max_paths_per_sink": state.get("agent3_max_paths_per_sink", 8),
        "agent3_max_path_depth": state.get("agent3_max_path_depth", 32),
        "max_total_time": state.get("fuzz_max_total_time", ""),
        "continue_on_crash": state.get("fuzz_continue_on_crash", True),
        "max_crashes": state.get("fuzz_max_crashes", 50),
        "detect_leaks": state.get("fuzz_detect_leaks", False),
    }
    for g, val in global_map.items():
        if g in input_props:
            input_data[g] = val

    contracts = state.get("semantic_contracts") or []
    internal_fields = INTERNAL_AGENT_INPUT_FIELDS.get(agent_id, set())
    if "semantic_contracts" in input_props or "semantic_contracts" in internal_fields:
        input_data["semantic_contracts"] = contracts
    if "selected_contract" in input_props and contracts:
        input_data["selected_contract"] = contracts[0]
    if "source_to_sink_contract" in input_props and contracts:
        input_data["source_to_sink_contract"] = contracts[0]
    if "firmware_state_model" in input_props and isinstance(state.get("firmware_state_model"), dict):
        input_data["firmware_state_model"] = state["firmware_state_model"]

    # 2. Collect from ALL completed agent outputs
    completed_phases = state.get("completed_phases", [])
    all_agent_outputs = state.get("agent_outputs", {})

    # Determine which agents have already completed in pipeline order. Later
    # agents are closer upstream and should override broad discovery outputs
    # (e.g. Agent4's selected contract replaces Agent3's full slice set).
    completed_agent_ids: List[str] = []
    pipeline_cfg = load_pipeline_config()
    for phase in pipeline_cfg["orchestration"]["execution_order"]:
        if phase["phase"] in completed_phases:
            for aid in phase["agents"]:
                if aid not in completed_agent_ids:
                    completed_agent_ids.append(aid)
    # Also look at what's in agent_outputs
    for aid in all_agent_outputs:
        if aid not in completed_agent_ids:
            completed_agent_ids.append(aid)

    # Collect needed fields from all completed agents
    needed_fields = set(input_props.keys()) | internal_fields
    for cid in completed_agent_ids:
        c_result = all_agent_outputs.get(cid, {})
        c_output = c_result.get("output", {}) if isinstance(c_result, dict) else {}
        if not isinstance(c_output, dict):
            continue
        for field in c_output:
            if field == "output_dir":
                continue
            if field in needed_fields:
                input_data[field] = c_output[field]

        if "inherited_fidelity" in needed_fields:
            fidelity = c_output.get("fidelity")
            if fidelity:
                input_data["inherited_fidelity"] = fidelity
        if "source_to_sink_missing_helpers" in needed_fields:
            missing = c_output.get("missing_critical_helpers") or c_output.get("source_to_sink_missing_helpers")
            if missing is not None:
                input_data["source_to_sink_missing_helpers"] = missing

    # 3. Apply default values for optional fields still missing
    for field, prop in input_props.items():
        if field not in input_data and "default" in prop:
            input_data[field] = prop["default"]

    if "source_to_sink_contract" in input_props and isinstance(input_data.get("selected_contract"), dict):
        input_data["source_to_sink_contract"] = input_data["selected_contract"]

    return build_agent_input_view(agent_id, input_data, state)


def _identity_name(value: Any) -> str:
    return str(value or "").strip().lower()


def _identity_addr(value: Any) -> str:
    return str(value or "").strip().lower()


def filter_agent3_overlapping_sinks(input_data: Dict[str, Any]) -> None:
    """Remove Agent2 sinks that overlap Agent1 entries before Agent3 slicing.

    Agent2 keeps complete discovery evidence. This filter only narrows the
    merged Agent3 input to avoid entry==sink wrapper contracts.
    """
    entries = [e for e in input_data.get("entry_points", []) if isinstance(e, dict)]
    sinks = [s for s in input_data.get("sink_functions", []) if isinstance(s, dict)]
    if not entries or not sinks:
        input_data.setdefault("filtered_sink_functions", [])
        return

    entry_names = {
        _identity_name(entry.get("name"))
        for entry in entries
        if _identity_name(entry.get("name"))
    }
    entry_addrs = {
        _identity_addr(entry.get("address") or entry.get("addr"))
        for entry in entries
        if _identity_addr(entry.get("address") or entry.get("addr"))
    }

    kept = []
    filtered = []
    for sink in sinks:
        sink_name = _identity_name(sink.get("name"))
        sink_addr = _identity_addr(sink.get("address") or sink.get("addr"))
        reasons = []
        if sink_name and sink_name in entry_names:
            reasons.append("sink name overlaps Agent1 entry point")
        if sink_addr and sink_addr in entry_addrs:
            reasons.append("sink address overlaps Agent1 entry point")
        if reasons:
            item = copy.deepcopy(sink)
            item["filter_reason"] = "; ".join(reasons)
            filtered.append(item)
        else:
            kept.append(sink)

    input_data["sink_functions"] = kept
    input_data["filtered_sink_functions"] = filtered


def normalize_path_inputs(input_data: Dict[str, Any], state: Dict[str, Any]) -> None:
    """Resolve relative artifact paths emitted by upstream agents."""
    output_base = Path(str(state.get("output_dir") or ".")).expanduser().resolve()

    def resolve_existing(raw: Any) -> str:
        path = Path(str(raw)).expanduser()
        if path.is_absolute():
            return str(path)
        candidates = [
            output_base / path,
            WORK_DIR / path,
            PROJECT_ROOT / path,
        ]
        for candidate in candidates:
            if candidate.exists():
                return str(candidate.resolve())
        return str((output_base / path).resolve())

    if isinstance(input_data.get("source_files"), list):
        input_data["source_files"] = [resolve_existing(p) for p in input_data["source_files"]]
    if isinstance(input_data.get("fuzzer_driver"), str) and input_data.get("fuzzer_driver"):
        input_data["fuzzer_driver"] = resolve_existing(input_data["fuzzer_driver"])
    if isinstance(input_data.get("binary_path"), str) and input_data.get("binary_path"):
        input_data["binary_path"] = resolve_existing(input_data["binary_path"])
    if isinstance(input_data.get("seed_dir"), str) and input_data.get("seed_dir"):
        input_data["seed_dir"] = resolve_existing(input_data["seed_dir"])


def prepare_semantic_analyst_input(input_data: Dict[str, Any], state: Dict[str, Any]) -> None:
    """Build a bounded evidence bundle for Agent3.5 semantic enrichment."""
    budget = max(1, int(state.get("semantic_analysis_budget", input_data.get("semantic_analysis_budget", 20)) or 20))
    slices = [s for s in input_data.get("slices", []) if isinstance(s, dict)]
    contracts = [c for c in input_data.get("semantic_contracts", []) if isinstance(c, dict)]
    all_ranked = rank_contract_candidates(slices, contracts, len(contracts)) if slices and contracts else []
    ranked = select_ranked_contracts_coverage_aware(all_ranked, budget)
    max_snippets = max(1, _config_int("PIPELINE", "AGENT35_MAX_SNIPPETS_PER_CANDIDATE", 6))
    max_snippet_chars = max(200, _config_int("PIPELINE", "AGENT35_MAX_SNIPPET_CHARS", 1200))
    candidates = [
        build_semantic_evidence_bundle(
            r,
            input_data.get("ida_export_dir", ""),
            max_snippets=max_snippets,
            max_snippet_chars=max_snippet_chars,
        )
        for r in ranked
    ]
    input_data["analysis_candidates"] = candidates
    input_data["candidate_summary"] = {
        "candidate_count": len(candidates),
        "total_slices_available": len(slices),
        "total_contracts_available": len(contracts),
        "semantic_analysis_budget": budget,
        "selection_policy": "entry_coverage_class_diversity_quality",
        "selected_entry_count": len({str(item.get("entry") or "").lower() for item in ranked}),
        "max_snippets_per_candidate": max_snippets,
        "max_snippet_chars": max_snippet_chars,
    }
    input_data.pop("semantic_contracts", None)
    input_data.pop("slices", None)
    input_data["semantic_analysis_budget"] = budget


def build_semantic_evidence_bundle(
    ranked_target: Dict[str, Any],
    ida_export_dir: Any,
    max_snippets: int = 6,
    max_snippet_chars: int = 1200,
) -> Dict[str, Any]:
    slice_item = ranked_target["slice"] if isinstance(ranked_target.get("slice"), dict) else {}
    contract = ranked_target["contract"] if isinstance(ranked_target.get("contract"), dict) else {}
    decompile_files = prioritize_semantic_decompile_files(
        build_decompile_file_list(ida_export_dir, [ranked_target["slice"]])
    )
    evidence_windows = []
    for item in decompile_files[:max_snippets]:
        path = Path(str(item.get("path") or "")).expanduser()
        text = ""
        if path.exists() and path.is_file():
            source_text = path.read_text(encoding="utf-8", errors="replace")
            text = _extract_semantic_evidence_window(source_text, max_snippet_chars)
        evidence_windows.append(
            {
                "function": item.get("function", ""),
                "addr": item.get("addr", ""),
                "role": item.get("role", ""),
                "path": str(path),
                "text": text,
            }
        )
    path_nodes = [
        _compact_nonempty(node, ("name", "addr", "address", "role"))
        for node in slice_item.get("path_nodes") or []
        if isinstance(node, dict)
    ]
    obligations = [
        _compact_nonempty(item, ("function", "role", "obligation", "reason"))
        for item in contract.get("semantic_obligations") or []
        if isinstance(item, dict)
    ]
    return {
        "contract_id": ranked_target.get("contract_id"),
        "entry": _compact_named_endpoint(contract.get("entry"), ("name", "address", "receiver")),
        "sink": _compact_named_endpoint(
            contract.get("sink"),
            (
                "name",
                "address",
                "addr",
                "category",
                "danger_level",
                "vulnerability_classes",
                "wrapped_sink",
                "evidence_requirements",
            ),
        ),
        "path_nodes": path_nodes,
        "semantic_obligations": obligations,
        "input_channel": _compact_nonempty(contract.get("input_channel"), ("kind", "delivery", "receiver")),
        "evidence_windows": evidence_windows,
    }


SEMANTIC_EVIDENCE_RE = re.compile(
    r"\b(?:getenv|read|recv|recvfrom|fread|fgets|strcpy|strcat|memcpy|sprintf|snprintf|"
    r"vsnprintf|system|popen|exec[a-z0-9_]*|open|fopen|connect|unlink|rename|"
    r"auth|session|dispatch|parse|decode|query|cookie|content|action|nvram|config)\b",
    re.IGNORECASE,
)


def _extract_semantic_evidence_window(text: str, max_chars: int) -> str:
    """Extract bounded windows around semantically relevant operations."""
    limit = max(200, int(max_chars))
    matches = list(SEMANTIC_EVIDENCE_RE.finditer(text))
    if not matches:
        return text[:limit]
    ranges: List[Tuple[int, int]] = []
    radius = max(120, min(360, limit // 3))
    for match in matches:
        start = max(0, match.start() - radius)
        end = min(len(text), match.end() + radius)
        if ranges and start <= ranges[-1][1] + 40:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((start, end))
    chunks: List[str] = []
    used = 0
    for start, end in ranges:
        chunk = text[start:end].strip()
        remaining = limit - used
        if remaining <= 0:
            break
        if chunks:
            separator = "\n/* ... */\n"
            if len(separator) >= remaining:
                break
            chunks.append(separator)
            used += len(separator)
            remaining = limit - used
        chunks.append(chunk[:remaining])
        used += min(len(chunk), remaining)
    return "".join(chunks)[:limit]


def prioritize_semantic_decompile_files(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    keywords = (
        "entry", "sink", "parse", "parser", "dispatch", "handler", "auth",
        "session", "config", "nvram", "uci", "command", "cmd", "system",
        "open", "fopen", "exec", "format",
    )

    def score(item: Dict[str, Any]) -> Tuple[int, str]:
        text = f"{item.get('role', '')} {item.get('function', '')}".lower()
        value = 0
        if item.get("role") in {"entry", "sink"}:
            value += 100
        value += sum(10 for kw in keywords if kw in text)
        return -value, str(item.get("function", ""))

    return sorted(items, key=score)


def _slice_contract_id(slice_item: Dict[str, Any]) -> str:
    embedded = slice_item.get("source_to_sink_contract")
    if isinstance(embedded, dict):
        return str(embedded.get("contract_id") or "")
    return ""


def _contract_text(contract: Dict[str, Any], *fields: str) -> str:
    parts: List[str] = []
    for field in fields:
        value = contract.get(field)
        if isinstance(value, dict):
            parts.extend(str(v) for v in value.values() if v not in (None, "", [], {}))
        elif isinstance(value, list):
            parts.extend(str(v) for v in value)
        elif value not in (None, "", [], {}):
            parts.append(str(value))
    return " ".join(parts).lower()


def score_sink_impact(contract: Dict[str, Any], slice_item: Dict[str, Any]) -> int:
    sink = contract.get("sink") if isinstance(contract.get("sink"), dict) else {}
    sink_name = _contract_name(contract.get("sink") or slice_item.get("sink")).lower()
    category = str(sink.get("category") or "").lower()
    danger = str(sink.get("danger_level") or "").lower()

    if category in {"execution", "command_execution", "process"}:
        base = 100
    elif category == "firmware_wrapper_sink":
        base = 92
    elif category == "config_state":
        base = 88
    elif category == "network":
        base = 82
    elif category == "file_access":
        base = 76
    elif category in {"memory", "memory_write", "buffer"}:
        base = 80
    elif category in {"string", "format", "format_string"}:
        base = 72
    elif category in {"file", "filesystem", "privileged_io"}:
        base = 68
    elif category in {"allocation"}:
        base = 45
    else:
        execution_names = {"system", "popen", "execlp", "execve", "execv", "execl"}
        memory_names = {"strcpy", "strcat", "memcpy", "memmove", "strncpy"}
        format_names = {"sprintf", "snprintf", "vsnprintf", "printf"}
        allocation_names = {"malloc", "realloc", "free", "calloc"}
        if sink_name in execution_names:
            base = 100
        elif sink_name in memory_names:
            base = 80
        elif sink_name in format_names:
            base = 72
        elif sink_name in allocation_names:
            base = 45
        else:
            base = 30

    danger_bonus = {"critical": 20, "high": 12, "medium": 5, "low": 0}.get(danger, 0)
    return base + danger_bonus


def score_input_controllability(contract: Dict[str, Any]) -> int:
    channel = contract.get("input_channel") if isinstance(contract.get("input_channel"), dict) else {}
    kind = str(channel.get("kind") or "").lower()
    delivery = " ".join(str(v).lower() for v in channel.get("delivery") or [])
    text = f"{kind} {delivery} {_contract_text(channel, 'evidence')}"
    if any(k in text for k in ("http", "cgi", "soap", "hnap", "socket", "recv", "network")):
        return 90
    if any(k in text for k in ("env", "stdin", "file", "argv", "read")):
        return 70
    if "bytes" in text:
        return 40
    return 20


def score_entry_reachability(contract: Dict[str, Any]) -> int:
    entry = contract.get("entry") if isinstance(contract.get("entry"), dict) else {}
    receiver = str(entry.get("receiver") or "").lower()
    reason = str(entry.get("reason") or "").lower()
    text = f"{receiver} {reason} {_contract_name(contract.get('entry')).lower()}"
    score = 0
    if any(k in text for k in ("http", "cgi", "soap", "hnap", "upnp", "request", "handler", "daemon")):
        score += 80
    elif any(k in text for k in ("socket", "network", "recv")):
        score += 70
    elif any(k in text for k in ("file", "cli", "argv", "stdin", "env")):
        score += 55
    else:
        score += 25
    if entry.get("address"):
        score += 10
    if reason:
        score += 10
    if entry.get("is_low_priority") is True:
        score -= 40
    return max(0, score)


def score_semantic_obligations(contract: Dict[str, Any]) -> int:
    obligations = [o for o in contract.get("semantic_obligations") or [] if isinstance(o, dict)]
    if not obligations:
        return 0
    preserve = sum(1 for o in obligations if o.get("obligation") == "preserve")
    critical = sum(1 for o in obligations if o.get("role") in {"entry", "sink", "semantic_helper", "path_function"})
    return min(80, preserve * 8 + critical * 4)


def score_binary_evidence(contract: Dict[str, Any]) -> int:
    evidence = contract.get("binary_evidence") if isinstance(contract.get("binary_evidence"), dict) else {}
    score = 0
    entry = evidence.get("entry") if isinstance(evidence.get("entry"), dict) else {}
    sink = evidence.get("sink") if isinstance(evidence.get("sink"), dict) else {}
    if entry.get("address"):
        score += 20
    if sink.get("address"):
        score += 20
    if evidence.get("path_nodes"):
        score += 20
    if contract.get("required_call_edges"):
        score += 20
    if contract.get("call_path"):
        score += 10
    return score


def score_contract_candidate(slice_item: Dict[str, Any], contract: Dict[str, Any]) -> Tuple[int, Dict[str, int]]:
    path_len = len(slice_item.get("path") or contract.get("call_path") or [])
    hypothesis = contract.get("input_dependency_hypothesis") if isinstance(contract.get("input_dependency_hypothesis"), dict) else {}
    confidence = str(hypothesis.get("confidence") or (contract.get("semantic_enrichment") or {}).get("confidence") or "").lower()
    confidence_bonus = {"high": 30, "medium": 15, "low": 5}.get(confidence, 0)
    risk_flags = contract.get("risk_flags") if isinstance(contract.get("risk_flags"), list) else []
    risk_penalty = min(60, 10 * len(risk_flags))
    components = {
        "sink_impact": score_sink_impact(contract, slice_item),
        "input_controllability": score_input_controllability(contract),
        "entry_reachability": score_entry_reachability(contract),
        "semantic_obligations": score_semantic_obligations(contract),
        "binary_evidence": score_binary_evidence(contract),
        "llm_input_dependency": confidence_bonus,
        "llm_risk_penalty": risk_penalty,
        "path_length_penalty": path_len * 20,
    }
    score = (
        1000 * components["sink_impact"]
        + 300 * components["input_controllability"]
        + 200 * components["entry_reachability"]
        + 150 * components["semantic_obligations"]
        + 100 * components["binary_evidence"]
        + 200 * components["llm_input_dependency"]
        - 200 * components["llm_risk_penalty"]
        - components["path_length_penalty"]
    )
    return score, components


def rank_contract_candidates(
    slices: List[Dict[str, Any]],
    contracts: List[Dict[str, Any]],
    limit: int,
) -> List[Dict[str, Any]]:
    contracts_by_id = {
        str(c.get("contract_id") or ""): c
        for c in contracts
        if isinstance(c, dict) and c.get("contract_id")
    }
    ranked: List[Dict[str, Any]] = []
    seen = set()
    for slice_item in slices:
        if not isinstance(slice_item, dict):
            continue
        cid = _slice_contract_id(slice_item)
        contract = contracts_by_id.get(cid)
        if contract is None:
            embedded = slice_item.get("source_to_sink_contract")
            contract = embedded if isinstance(embedded, dict) else {}
            cid = str(contract.get("contract_id") or cid)
        if not contract or cid in seen:
            continue
        seen.add(cid)
        score, components = score_contract_candidate(slice_item, contract)
        ranked.append(
            {
                "contract_id": cid,
                "entry": _contract_name(contract.get("entry") or slice_item.get("entry")),
                "sink": _contract_name(contract.get("sink") or slice_item.get("sink")),
                "selected_slice_id": str(slice_item.get("slice_id") or ""),
                "call_path": contract.get("call_path") or slice_item.get("path") or [],
                "score": score,
                "score_components": components,
                "contract": contract,
                "slice": slice_item,
            }
        )
    ranked.sort(
        key=lambda item: (
            -int(item.get("score", 0)),
            len(item.get("call_path") or []),
            str(item.get("entry") or ""),
            str(item.get("sink") or ""),
            str(item.get("contract_id") or ""),
        )
    )
    for idx, item in enumerate(ranked[: max(1, int(limit))], start=1):
        item["rank"] = idx
    return ranked[: max(1, int(limit))]


def _ranked_contract_entry_key(item: Dict[str, Any]) -> str:
    contract = item.get("contract") if isinstance(item.get("contract"), dict) else {}
    evidence = contract.get("binary_evidence") if isinstance(contract.get("binary_evidence"), dict) else {}
    entry_evidence = evidence.get("entry") if isinstance(evidence.get("entry"), dict) else {}
    address = str(entry_evidence.get("address") or entry_evidence.get("addr") or "").strip().lower()
    return address or str(item.get("entry") or "").strip().lower()


def _ranked_contract_vulnerability_classes(item: Dict[str, Any]) -> Tuple[str, ...]:
    contract = item.get("contract") if isinstance(item.get("contract"), dict) else {}
    metadata = _sink_metadata_from_contract(contract)
    classes = [str(value) for value in metadata.get("vulnerability_classes") or [] if str(value).strip()]
    if not classes:
        classes = [str(metadata.get("category") or "unknown")]
    return tuple(sorted(set(classes)))


def select_ranked_contracts_coverage_aware(
    ranked: List[Dict[str, Any]], limit: int
) -> List[Dict[str, Any]]:
    """Bound a ranked list while preserving entry and vulnerability diversity."""
    if not ranked:
        return []
    limit = min(len(ranked), max(1, int(limit)))
    pools: Dict[str, List[int]] = {}
    for position, item in enumerate(ranked):
        pools.setdefault(_ranked_contract_entry_key(item), []).append(position)

    selected_positions: List[int] = []
    selected_set = set()
    selection_stage: Dict[int, str] = {}
    entry_counts: Dict[str, int] = {}
    selected_classes: Dict[str, set] = {}

    def choose(position: int, stage: str) -> None:
        selected_positions.append(position)
        selected_set.add(position)
        selection_stage[position] = stage
        entry_key = _ranked_contract_entry_key(ranked[position])
        entry_counts[entry_key] = entry_counts.get(entry_key, 0) + 1
        selected_classes.setdefault(entry_key, set()).update(
            _ranked_contract_vulnerability_classes(ranked[position])
        )

    # Dict insertion order follows the upstream quality ranking, so a budget
    # smaller than the number of entries still keeps the strongest entry roots.
    entry_order = list(pools)
    for entry_key in entry_order:
        if len(selected_positions) >= limit:
            break
        choose(pools[entry_key][0], "entry_coverage")

    progress = True
    while len(selected_positions) < limit and progress:
        progress = False
        for entry_key in entry_order:
            unseen = [
                position
                for position in pools[entry_key]
                if position not in selected_set
                and not set(_ranked_contract_vulnerability_classes(ranked[position])).issubset(
                    selected_classes.get(entry_key, set())
                )
            ]
            if not unseen:
                continue
            choose(unseen[0], "class_diversity")
            progress = True
            if len(selected_positions) >= limit:
                break

    while len(selected_positions) < limit:
        remaining = [position for position in range(len(ranked)) if position not in selected_set]
        if not remaining:
            break

        def marginal(position: int) -> Tuple[float, int]:
            item = ranked[position]
            entry_key = _ranked_contract_entry_key(item)
            classes = _ranked_contract_vulnerability_classes(item)
            repeated_classes = sum(
                1 for value in classes if value in selected_classes.get(entry_key, set())
            )
            normalized_quality = 1.0 - (position / max(1, len(ranked) - 1))
            adjusted = (
                normalized_quality
                - 0.22 * math.log1p(entry_counts.get(entry_key, 0))
                - 0.10 * math.log1p(repeated_classes)
            )
            return adjusted, -position

        choose(max(remaining, key=marginal), "quality_fill")

    selected = []
    for budget_rank, position in enumerate(selected_positions, start=1):
        item = copy.deepcopy(ranked[position])
        item["budget_rank"] = budget_rank
        item["budget_selection_stage"] = selection_stage[position]
        selected.append(item)
    return selected


LIKELIHOOD_LABEL_ORDER = {"high": 3, "medium": 2, "low": 1}


def rank_contract_candidates_by_likelihood(
    slices: List[Dict[str, Any]],
    contracts: List[Dict[str, Any]],
    limit: int,
) -> List[Dict[str, Any]]:
    contracts_by_id = {
        str(c.get("contract_id") or ""): c
        for c in contracts
        if isinstance(c, dict) and c.get("contract_id")
    }
    slices_by_id = {
        _slice_contract_id(s): s
        for s in slices
        if isinstance(s, dict) and _slice_contract_id(s)
    }
    ranked = []
    for cid, contract in contracts_by_id.items():
        likelihood = contract.get("vulnerability_likelihood")
        if not isinstance(likelihood, dict):
            continue
        slice_item = slices_by_id.get(cid, {})
        fallback_score, components = score_contract_candidate(slice_item, contract)
        try:
            llm_score = int(likelihood.get("score", 0))
        except (TypeError, ValueError):
            llm_score = 0
        try:
            llm_rank = int(likelihood.get("rank", 0))
        except (TypeError, ValueError):
            llm_rank = 0
        label = str(likelihood.get("label") or "").lower()
        recommended = bool(likelihood.get("recommended_for_reconstruction"))
        score = (
            1000000 * (1 if recommended else 0)
            + 10000 * LIKELIHOOD_LABEL_ORDER.get(label, 0)
            + 100 * max(0, min(100, llm_score))
            + min(9999, max(0, fallback_score // 1000))
        )
        ranked.append(
            {
                "contract_id": cid,
                "entry": _contract_name(contract.get("entry") or slice_item.get("entry")),
                "sink": _contract_name(contract.get("sink") or slice_item.get("sink")),
                "selected_slice_id": str(slice_item.get("slice_id") or ""),
                "call_path": contract.get("call_path") or slice_item.get("path") or [],
                "score": score,
                "score_components": {
                    **components,
                    "agent35_likelihood_score": llm_score,
                    "agent35_likelihood_label": LIKELIHOOD_LABEL_ORDER.get(label, 0),
                    "agent35_recommended": 1 if recommended else 0,
                },
                "agent35_rank": llm_rank,
                "vulnerability_likelihood": copy.deepcopy(likelihood),
                "contract": contract,
                "slice": slice_item,
            }
        )
    ranked.sort(
        key=lambda item: (
            int(item.get("agent35_rank") or 10**9) if int(item.get("agent35_rank") or 0) > 0 else 10**9,
            -int(item.get("score") or 0),
            len(item.get("call_path") or []),
            str(item.get("entry") or ""),
            str(item.get("sink") or ""),
            str(item.get("contract_id") or ""),
        )
    )
    for idx, item in enumerate(ranked[: max(1, int(limit))], start=1):
        item["rank"] = idx
    return ranked[: max(1, int(limit))]


def compact_ranked_contract(ranked_target: Dict[str, Any]) -> Dict[str, Any]:
    keep = {
        "rank",
        "contract_id",
        "entry",
        "sink",
        "selected_slice_id",
        "call_path",
        "score",
        "score_components",
        "agent35_rank",
        "vulnerability_likelihood",
        "selection_strategy",
        "selection_rank",
        "budget_selection_stage",
        "budget_rank",
    }
    return {k: copy.deepcopy(ranked_target.get(k)) for k in keep if k in ranked_target}


def narrow_reconstruction_scope(input_data: Dict[str, Any], max_contracts: int = 3) -> None:
    """Keep Agent4 prompt bounded to top-ranked semantic contracts."""
    slices = [s for s in input_data.get("slices", []) if isinstance(s, dict)]
    contracts = [c for c in input_data.get("semantic_contracts", []) if isinstance(c, dict)]
    if not slices:
        return
    ranked = select_campaign_contracts(slices, contracts, max_contracts)
    selected_slices = [r["slice"] for r in ranked]
    selected_contracts = [r["contract"] for r in ranked]

    selected_contracts = [compact_contract_for_prompt(c) for c in selected_contracts]
    input_data["slices"] = [compact_slice_for_prompt(s) for s in selected_slices]
    input_data["semantic_contracts"] = selected_contracts
    input_data["ranked_contracts"] = [compact_ranked_contract(r) for r in ranked]
    input_data["decompile_files"] = build_decompile_file_list(
        input_data.get("ida_export_dir", ""),
        selected_slices,
    )
    if selected_contracts:
        input_data["selected_contract"] = selected_contracts[0]


def compact_contract_for_prompt(contract: Dict[str, Any]) -> Dict[str, Any]:
    """Drop recursive/legacy fields while preserving contract semantics."""
    if not isinstance(contract, dict):
        return {}
    keep = {
        "contract_id",
        "entry",
        "sink",
        "call_path",
        "required_call_edges",
        "semantic_obligations",
        "symbolic_path_contract_refs",
        "symbolic_path_obligations",
        "symbolic_path_contract_summaries",
        "input_channel",
        "binary_evidence",
        "quality",
        "input_dependency_hypothesis",
        "state_dependencies",
        "risk_flags",
        "vulnerability_likelihood",
    }
    compact = {k: contract.get(k) for k in keep if k in contract}
    quality = compact.get("quality")
    if isinstance(quality, dict):
        compact["quality"] = {
            k: quality.get(k)
            for k in (
                "fidelity", "campaign_eligible", "source_to_sink_complete", "gate_status",
                "critical_semantic_stubs", "bounded_semantic_equivalence",
                "verified_symbolic_paths", "unverified_symbolic_paths",
            )
            if k in quality
        }
    return compact


def compact_slice_for_prompt(slice_item: Dict[str, Any]) -> Dict[str, Any]:
    """Keep Agent4 slice input bounded and non-recursive."""
    if not isinstance(slice_item, dict):
        return {}
    compact = {
        "entry": slice_item.get("entry"),
        "sink": slice_item.get("sink"),
        "path": slice_item.get("path"),
        "path_nodes": slice_item.get("path_nodes"),
        "call_edges": slice_item.get("call_edges"),
        "semantic_relevance": slice_item.get("semantic_relevance"),
        "candidate_metadata": slice_item.get("candidate_metadata"),
        "selection": slice_item.get("selection"),
    }
    embedded = slice_item.get("source_to_sink_contract")
    if isinstance(embedded, dict):
        compact["source_to_sink_contract"] = compact_contract_for_prompt(embedded)
    return {k: v for k, v in compact.items() if v not in (None, "", [], {})}


def build_decompile_file_list(ida_export_dir: Any, slices: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Resolve selected slice nodes to bounded IDA-NO-MCP decompile files."""
    export_dir = Path(str(ida_export_dir or "")).expanduser()
    decompile_dir = export_dir / "decompile"
    if not decompile_dir.exists():
        return []

    files_by_addr: Dict[str, Path] = {}
    for path in decompile_dir.glob("*.c"):
        files_by_addr[path.stem.lower()] = path

    resolved: List[Dict[str, str]] = []
    seen = set()
    for slice_item in slices:
        for node in slice_item.get("path_nodes") or []:
            if not isinstance(node, dict):
                continue
            addr = str(node.get("addr") or node.get("address") or "").strip()
            if not addr:
                continue
            key = addr.lower().removeprefix("0x")
            path = files_by_addr.get(key)
            name = str(node.get("name") or "").strip()
            if not path or str(path) in seen:
                continue
            seen.add(str(path))
            resolved.append(
                {
                    "function": name,
                    "addr": addr,
                    "role": str(node.get("role") or ""),
                    "path": str(path),
                }
            )
    return resolved


def build_task_prompt(agent_id: str, config: Dict[str, Any], input_data: Dict[str, Any],
                      state: Dict[str, Any]) -> str:
    """Build the task prompt for this agent."""
    pipeline = load_pipeline_config()
    agent_name = config["name"]
    stage = config.get("pipeline_stage", "?")
    desc = config.get("description", "")

    # Basic task
    lines = [
        f"Agent: {agent_name} (Stage {stage})",
        f"Role: {desc}",
        "",
        "Your structured input is provided below.",
    ]

    # Add context from pipeline state
    completed = state.get("completed_phases", [])
    if completed:
        lines.extend([
            "",
            "Completed upstream phases:",
            *[f"  - Phase {p}" for p in completed],
        ])

    # If this is Agent3 (merged with Agent3.1), add instruction
    if agent_id == "agent3_call_graph_slicer":
        lines.extend([
            "",
            "After slicing, apply semantic relevance labeling (merged Agent3.1):",
            "  - For each function in the slice path:",
            "    - Label 'non_stub' if it contains input-processing keywords",
            "    - Label 'stub' if it's logging/cleanup/environment",
            "    - Environment/lock functions can be documented stubs",
            "    - Entry, sink, and path functions are 'non_stub' by default",
        ])

    # If this is Agent4, add recovery-mode instructions only.
    # Self-evaluation is handled by the separate LLM evaluator (Agent4.5),
    # not by Agent4 itself. The system prompt explicitly says Agent4 is a code
    # generator, not a quality evaluator.
    if agent_id == "agent4_decompiler":
        lines.extend([
            "",
            "If recovery_mode=true:",
            "  - Read recovery_hints and edit only the listed existing source files",
            "  - Make the smallest local changes that address every deterministic violation",
            "  - Do not regenerate complete functions, rename variables, optimize control flow, or delete passing code",
            "  - Return the normal Agent4 JSON; the runner's deterministic validation is authoritative",
        ])

    if agent_id == "agent5_fuzzer_generator":
        lines.extend([
            "",
            "AGENT5 JSON-ONLY OUTPUT RULE:",
            "  - After writing files, output exactly one top-level JSON object and nothing else",
            "  - The first stdout character must be { and the last character before TERMINATE must be }",
            "  - Do not output prose, Markdown fences, headings, summaries, notes, or nested standalone JSON snippets",
            "  - Include at least status and fuzzer_driver in the top-level object when generation succeeds",
            "",
            "Env-block ABI precision:",
            "  - For KEY=VALUE\\0...\\0\\0stdin, stdin begins immediately after the empty-entry NUL",
            "  - In the loop shape where offset points at the empty entry, use offset += 1, not offset += 2",
            "  - Do not drop the first stdin byte after the double-NUL terminator",
            "",
            "Harness runtime-state safety:",
            "  - Do not use the address of an extern/global pointer (for example &off_433120 where off_433120 is void*) as backing storage for a struct sentinel.",
            "  - If target state needs a linked-list sentinel, allocate real storage (static struct/heap node) or preserve the reconstructed global's true storage shape; never write alias->field through a casted pointer-global address.",
            "",
            "If recovery_mode=true:",
            "  - Read recovery_hints and edit only allowed_files owned by Agent5",
            "  - Fix driver framing, env parsing, sandbox, ABI, or observation findings locally",
            "  - Do not change reconstructed firmware semantics or claim campaign eligibility",
            "  - The runner will rerun deterministic hook/env/ABI enforcement and the harness gate",
        ])

    if agent_id == "agent6_compiler":
        lines.extend([
            "",
            "If recovery_mode=true:",
            "  - Repair only compiler/linker/build findings listed in recovery_hints",
            "  - Do not clear inherited semantic gaps or change campaign eligibility",
            "  - If the finding belongs to Agent4 or Agent5, return recovery_status=unrepairable_by_current_agent",
            "  - The runner's compilation gate remains authoritative",
        ])

    return "\n".join(lines)


# ── CLI Entry Point ────────────────────────────────────────────────────────

def _validate_all() -> List[str]:
    """Validate all JSON configs (standalone, no imports from loader)."""
    errors = []
    required = ["agent_id", "name", "description", "pipeline_stage", "input_schema", "output_schema"]
    for path in sorted(AGENTS_DIR.glob("*.json")):
        if path.name == "pipeline.json":
            continue
        try:
            cfg = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            errors.append(f"{path.name}: parse error: {e}")
            continue
        for field in required:
            if field not in cfg:
                errors.append(f"{path.name}: missing '{field}'")
    # Pipeline
    try:
        pipeline = json.loads((AGENTS_DIR / "pipeline.json").read_text(encoding="utf-8"))
        for field in ["pipeline_id", "name", "orchestration"]:
            if field not in pipeline:
                errors.append(f"pipeline.json: missing '{field}'")
        # Check agent references
        agent_ids = set()
        for path in AGENTS_DIR.glob("agent*.json"):
            if path.name == "pipeline.json":
                continue
            cfg = json.loads(path.read_text(encoding="utf-8"))
            agent_ids.add(cfg["agent_id"])
        for phase in pipeline.get("orchestration", {}).get("execution_order", []):
            for agent_ref in phase.get("agents", []):
                if agent_ref not in agent_ids:
                    errors.append(f"pipeline.json references unknown agent '{agent_ref}'")
    except Exception as e:
        errors.append(f"pipeline.json: {e}")
    return errors


def _print_graph() -> None:
    """Print pipeline graph (standalone)."""
    pipeline = load_pipeline_config()
    agents = {}
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        if path.name == "pipeline.json":
            continue
        cfg = json.loads(path.read_text(encoding="utf-8"))
        agents[cfg["agent_id"]] = cfg

    print(f"\n{'='*60}")
    print(f"Pipeline: {pipeline['name']} v{pipeline['version']}")
    print(f"{'='*60}\n")

    for phase in pipeline["orchestration"]["execution_order"]:
        pn = phase["phase"]
        agents_str = ", ".join(
            f"{agents.get(a, {}).get('name', a)} ({a})"
            for a in phase["agents"]
        )
        parallel = " [PARALLEL]" if phase.get("parallel") else ""
        desc = phase.get("description", "")
        print(f"  Phase {pn}: {agents_str}{parallel}")
        if desc:
            print(f"           {desc}")
        print()

    # Agent details
    print("Agent Details:")
    for agent_id in sorted(agents.keys(), key=lambda a: agents[a].get("pipeline_stage", 99)):
        c = agents[agent_id]
        stage = c.get("pipeline_stage", "?")
        name = c["name"]
        llm = " [LLM]" if c.get("llm", {}).get("required") else " [DET]"
        print(f"  Stage {stage}: {name}{llm}")
        print(f"    {c.get('description', '')[:120]}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description="Firm-Slice-Fuzz Pipeline Runner (Claude Code CLI-based)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target_binary", nargs="?", help="Path to the firmware binary")
    parser.add_argument("--ida-export-dir", help="Path to IDA-NO-MCP *_export_for_ai directory")
    parser.add_argument("--ida-path", help="Path to IDA batch executable. Overrides [IDA_NO_MCP] IDA_PATH.")
    parser.add_argument("--claude-cmd", help="Path to Claude Code CLI. Overrides [CLAUDE] CMD and CLAUDE_CMD.")
    parser.add_argument("--output-dir", default="./pipeline_output", help="Pipeline output directory")
    parser.add_argument("--resume-state", help="Resume from an existing pipeline_state.json")
    parser.add_argument("--start-phase", type=int, default=1, help="Start from phase N (1-7)")
    parser.add_argument("--agent-timeout", type=int, default=600, help="Timeout per agent in seconds")
    parser.add_argument("--fuzz-time", type=int, help="libFuzzer -max_total_time in seconds (e.g. 43200 for 12 hours)")
    parser.add_argument("--max-contracts", type=int, help="Top-K semantic contracts to run as independent campaigns")
    parser.add_argument("--semantic-analysis", choices=["off", "llm"], help="Enable or disable LLM semantic enrichment after BFS slicing")
    parser.add_argument("--semantic-analysis-budget", type=int, help="Maximum contracts sent to the LLM semantic analyst")
    parser.add_argument("--agent3-max-paths-per-sink", type=int, help="Max BFS paths retained per entry-sink pair")
    parser.add_argument("--agent3-max-path-depth", type=int, help="Max BFS path depth in call graph nodes")
    parser.add_argument("--stop-after-phase", type=int, choices=range(1, 8), metavar="N", help="Stop after phase N is complete in each scope")
    parser.add_argument("--dry-run", action="store_true", help="Print execution plan without running")
    parser.add_argument("--graph", action="store_true", help="Print pipeline graph and exit")
    parser.add_argument("--validate", action="store_true", help="Validate JSON configs and exit")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")

    args = parser.parse_args()
    global CLAUDE_CMD
    CLAUDE_CMD = resolve_claude_cmd(args.claude_cmd)

    # Handle non-execution modes
    if args.validate:
        errors = _validate_all()
        if errors:
            for e in errors:
                print(f"  ERROR: {e}")
            sys.exit(1)
        print("All configs valid.")
        return

    if args.graph:
        _print_graph()
        return

    # Execution mode requires target
    if not args.target_binary and not args.ida_export_dir and not args.resume_state:
        parser.print_help()
        print("\nError: target_binary, --ida-export-dir, or --resume-state is required")
        sys.exit(1)

    target_binary = args.target_binary or ""
    ida_export_dir = args.ida_export_dir or ""
    output_dir = os.path.abspath(args.output_dir)

    # Create output dir
    os.makedirs(output_dir, exist_ok=True)

    if args.resume_state:
        resume_data = load_json(Path(args.resume_state).expanduser().resolve())
        target_binary = target_binary or resume_data.get("target_binary", "")
        ida_export_dir = ida_export_dir or resume_data.get("ida_export_dir", "")

    if target_binary and not ida_export_dir and args.dry_run:
        ida_export_dir = resolve_default_export_dir(target_binary)
    elif target_binary and not ida_export_dir and not args.resume_state:
        ok, export_or_error = run_ida_export(
            target_binary=target_binary,
            export_dir=None,
            ida_path=args.ida_path,
        )
        if not ok:
            print(f"\nError: {export_or_error}")
            sys.exit(1)
        ida_export_dir = export_or_error

    # Run pipeline
    result = run_pipeline(
        ida_export_dir=ida_export_dir,
        target_binary=target_binary,
        output_dir=output_dir,
        start_phase=args.start_phase,
        dry_run=args.dry_run,
        verbose=args.verbose,
        agent_timeout=args.agent_timeout,
        resume_state_path=args.resume_state,
        fuzz_time=args.fuzz_time,
        max_contracts=args.max_contracts,
        semantic_analysis=args.semantic_analysis,
        semantic_analysis_budget=args.semantic_analysis_budget,
        agent3_max_paths_per_sink=args.agent3_max_paths_per_sink,
        agent3_max_path_depth=args.agent3_max_path_depth,
        stop_after_phase=args.stop_after_phase,
    )

    # Return code
    quality = result.get("pipeline_quality", "failed")
    if quality == "success":
        sys.exit(0)
    elif quality == "partial":
        sys.exit(2)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
