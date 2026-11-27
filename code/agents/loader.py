"""
Configuration-based Pipeline Loader

Reads JSON agent configurations from agents/ and validates/prints the pipeline.

Usage:
    # Validate all configs
    python -m agents.loader --validate

    # Show pipeline graph
    python agents/loader.py --graph
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, Any, List


AGENTS_DIR = Path(__file__).parent


def load_agent_config(agent_id: str) -> Dict[str, Any]:
    """Load a single agent JSON configuration."""
    path = AGENTS_DIR / f"{agent_id}.json"
    if not path.exists():
        raise FileNotFoundError(f"Agent config not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_pipeline_config() -> Dict[str, Any]:
    """Load the pipeline orchestration configuration."""
    return load_agent_config("pipeline")


def load_all_agent_configs() -> Dict[str, Dict[str, Any]]:
    """Load all agent configurations."""
    configs = {}
    for path in sorted(AGENTS_DIR.glob("agent*.json")):
        if path.name == "pipeline.json":
            continue
        with open(path, "r", encoding="utf-8") as f:
            config = json.load(f)
            configs[config.get("agent_id", path.stem)] = config
    return configs


def validate_all_configs() -> List[str]:
    """Validate all agent JSON configurations."""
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
        agent_ids = {json.loads(p.read_text(encoding="utf-8"))["agent_id"]
                     for p in AGENTS_DIR.glob("agent*.json")}
        for phase in pipeline.get("orchestration", {}).get("execution_order", []):
            for ref in phase.get("agents", []):
                if ref not in agent_ids:
                    errors.append(f"pipeline.json: unknown agent '{ref}'")
    except Exception as e:
        errors.append(f"pipeline.json: {e}")
    return errors


def print_pipeline_graph() -> None:
    """Print the pipeline execution graph."""
    pipeline = load_pipeline_config()
    agents = load_all_agent_configs()

    print(f"\n{'='*60}")
    print(f"Pipeline: {pipeline['name']} v{pipeline['version']}")
    print(f"{'='*60}\n")

    for phase in pipeline["orchestration"]["execution_order"]:
        pn = phase["phase"]
        agents_str = ", ".join(f"{agents.get(a, {}).get('name', a)} ({a})" for a in phase["agents"])
        parallel = " [PARALLEL]" if phase.get("parallel") else ""
        desc = phase.get("description", "")
        print(f"  Phase {pn}: {agents_str}{parallel}")
        if desc:
            print(f"           {desc}")
        print()

    print("Agent Details:")
    for aid in sorted(agents, key=lambda a: agents[a].get("pipeline_stage", 99)):
        c = agents[aid]
        llm = " [LLM]" if c.get("llm", {}).get("required") else " [DET]"
        print(f"  Stage {c.get('pipeline_stage', '?')}: {c['name']}{llm}")
        print(f"    {c.get('description', '')[:120]}")
        print()


def main():
    parser = argparse.ArgumentParser(description="FirmFuzz Agent Config Loader")
    parser.add_argument("--validate", action="store_true", help="Validate all JSON configurations")
    parser.add_argument("--graph", action="store_true", help="Print pipeline execution graph")
    args = parser.parse_args()

    if args.validate:
        errors = validate_all_configs()
        if errors:
            for e in errors:
                print(f"  ERROR: {e}")
            sys.exit(1)
        n = len(list(AGENTS_DIR.glob("*.json")))
        print(f"All {n} configurations valid.")

    if args.graph:
        print_pipeline_graph()

    if not any([args.validate, args.graph]):
        parser.print_help()


if __name__ == "__main__":
    main()
