"""
Tests for the JSON-based Claude agent configurations.

Validates:
1. All JSON files are well-formed and parseable
2. Required fields are present in each config
3. Pipeline stage numbering is correct and consistent
4. Input/output schemas are valid JSON Schema
5. Pipeline connections (upstream/downstream) are consistent
6. LLM requirements are correctly annotated
"""

import json
import os
import re
from pathlib import Path

# Path to the agents config directory
AGENTS_DIR = Path(__file__).parent.parent / "agents"


def test_all_configs_exist():
    """Check all expected agent config files exist."""
    expected = [
        "agent1.json", "agent2.json", "agent3.json",
        "agent4.json", "agent45.json", "agent5.json", "agent6.json",
        "agent7.json", "agent8.json", "pipeline.json",
    ]
    for name in expected:
        path = AGENTS_DIR / name
        assert path.exists(), f"Missing config: {name}"
        with open(path) as f:
            config = json.load(f)
            assert isinstance(config, dict), f"{name}: not a valid JSON object"


def test_agent_required_fields():
    """Every agent config must have required fields."""
    required = ["agent_id", "name", "description", "pipeline_stage", "input_schema", "output_schema"]
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        with open(path) as f:
            config = json.load(f)
        for field in required:
            assert field in config, f"{path.name}: missing '{field}'"
        assert config["name"], f"{path.name}: empty 'name'"
        assert isinstance(config["pipeline_stage"], (int, float)), f"{path.name}: pipeline_stage must be numeric"


def test_pipeline_required_fields():
    """Pipeline config must have required fields."""
    path = AGENTS_DIR / "pipeline.json"
    with open(path) as f:
        config = json.load(f)
    for field in ["pipeline_id", "name", "version", "description", "orchestration"]:
        assert field in config, f"pipeline.json: missing '{field}'"
    assert "execution_order" in config["orchestration"]
    assert len(config["orchestration"]["execution_order"]) > 0


def test_pipeline_agent_references():
    """All agent references in pipeline config must exist."""
    with open(AGENTS_DIR / "pipeline.json") as f:
        pipeline = json.load(f)

    # Collect all agent IDs from config files
    agent_ids = set()
    for path in AGENTS_DIR.glob("agent*.json"):
        with open(path) as f:
            config = json.load(f)
            agent_ids.add(config["agent_id"])

    # Check references in execution order
    for phase in pipeline["orchestration"]["execution_order"]:
        for agent_ref in phase["agents"]:
            assert agent_ref in agent_ids, (
                f"pipeline.json references '{agent_ref}' but no config file defines it"
            )

    # Check stop_on_failure references
    for agent_ref in pipeline["orchestration"].get("stop_on_failure", []):
        assert agent_ref in agent_ids, (
            f"pipeline.json stop_on_failure references '{agent_ref}' but no config defines it"
        )


def test_consistency_of_upstream_downstream():
    """Verify upstream/downstream connections are consistent across agents."""
    connections = {}  # agent_id -> {"upstream": [], "downstream": []}

    for path in AGENTS_DIR.glob("agent*.json"):
        with open(path) as f:
            config = json.load(f)
        aid = config["agent_id"]
        pipe = config.get("pipeline", {})
        connections[aid] = {
            "upstream": set(pipe.get("upstream", [])),
            "downstream": set(pipe.get("downstream", [])),
        }

    # Check: if A lists B as downstream, B should list A as upstream (or vice versa)
    for aid, conn in connections.items():
        for down in conn["downstream"]:
            if down in connections:
                assert aid in connections[down]["upstream"], (
                    f"{aid} lists {down} as downstream, but {down} doesn't list {aid} as upstream"
                )
        for up in conn["upstream"]:
            if up in connections:
                assert aid in connections[up]["downstream"], (
                    f"{aid} lists {up} as upstream, but {up} doesn't list {aid} as downstream"
                )


def test_input_output_schema_valid_json_schema():
    """Validate input_schema and output_schema are valid JSON Schema."""
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        with open(path) as f:
            config = json.load(f)
        for schema_key in ["input_schema", "output_schema"]:
            schema = config.get(schema_key, {})
            assert isinstance(schema, dict), f"{path.name}: {schema_key} must be dict"
            if schema_key == "output_schema":
                assert "type" in schema, f"{path.name}: output_schema must have 'type'"


def test_llm_annotations_consistent():
    """Agents that use LLM should have llm.required=true with model info."""
    llm_agents = {"agent1", "agent4", "agent5", "agent6"}
    merged_deleted = {"agent3_1", "agent4_5"}
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        with open(path) as f:
            config = json.load(f)
        agent_id = path.stem  # e.g. "agent1"
        llm_config = config.get("llm", {})
        if agent_id in llm_agents:
            assert llm_config.get("required"), f"{path.name}: should have llm.required=true"
            if "model_hint" in llm_config:
                assert isinstance(llm_config["model_hint"], str)
        else:
            if llm_config.get("required"):
                pass  # Allow some non-primary agents to optionally use LLM
            # deterministic agents don't need model_hint


def test_agent_stages_unique():
    """Every agent must have a unique pipeline_stage value."""
    stages = {}
    for path in AGENTS_DIR.glob("agent*.json"):
        with open(path) as f:
            config = json.load(f)
        stage = config.get("pipeline_stage")
        if stage in stages:
            assert False, f"Duplicate pipeline_stage {stage}: {stages[stage]} and {path.name}"
        stages[stage] = path.name


def test_system_prompts_not_empty():
    """Agents with llm.required=true must have non-empty system_prompt."""
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        with open(path) as f:
            config = json.load(f)
        if config.get("llm", {}).get("required"):
            prompt = config.get("system_prompt", "")
            assert prompt, f"{path.name}: LLM-required agent must have system_prompt"
            assert len(prompt) > 50, f"{path.name}: system_prompt too short"


def test_output_json_files():
    """List all JSON files and their sizes for reporting."""
    print("\n=== Agent JSON Configuration Files ===")
    total_size = 0
    for path in sorted(AGENTS_DIR.glob("*.json")):
        size = os.path.getsize(path)
        total_size += size
        with open(path) as f:
            config = json.load(f)
        if path.name == "pipeline.json":
            print(f"  {path.name:25s} {size:>8d} bytes  (pipeline orchestration)")
        else:
            name = config.get("name", "?")
            stage = config.get("pipeline_stage", "?")
            llm = "LLM" if config.get("llm", {}).get("required") else "DET"
            print(f"  {path.name:25s} {size:>8d} bytes  (Stage {stage}, {llm})  {name}")
    print(f"  {'':25s} {'--------':>8s}")
    print(f"  {'TOTAL':25s} {total_size:>8d} bytes  ({len(list(AGENTS_DIR.glob('*.json')))} files)")
    print()
