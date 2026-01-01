import json
import subprocess
from pathlib import Path

from pipeline_runner import build_agent_input, run_agent3_slicer
from run_agent3 import (
    build_reverse_call_graph,
    classify_function,
    find_paths,
    reverse_reachable_nodes,
    select_slices_coverage_aware,
)


def _candidate(entry, sink, category, danger="high", vuln_class=None, suffix=""):
    entry_addr = {
        "entry_a": "0x1000",
        "entry_b": "0x2000",
        "entry_c": "0x3000",
    }[entry]
    return {
        "entry": entry,
        "sink": sink,
        "path": [entry, f"helper{suffix}", sink],
        "path_nodes": [
            {"name": entry, "addr": entry_addr, "role": "entry"},
            {"name": f"helper{suffix}", "addr": f"0x4{suffix or '0'}00", "role": "intermediate"},
            {"name": sink, "addr": f"0x5{suffix or '0'}00", "role": "sink"},
        ],
        "call_edges": [
            {"caller": entry, "caller_addr": entry_addr, "callee": f"helper{suffix}", "callee_addr": f"0x4{suffix or '0'}00"},
            {"caller": f"helper{suffix}", "caller_addr": f"0x4{suffix or '0'}00", "callee": sink, "callee_addr": f"0x5{suffix or '0'}00"},
        ],
        "semantic_relevance": {},
        "candidate_metadata": {
            "entry_address": entry_addr,
            "entry_receiver": "http",
            "entry_low_priority": False,
            "sink_category": category,
            "sink_danger_level": danger,
            "vulnerability_classes": [vuln_class or category],
        },
    }


def test_find_paths_respects_max_paths_per_sink():
    graph = {
        "entry": {"a", "b", "c"},
        "a": {"sink"},
        "b": {"sink"},
        "c": {"sink"},
    }

    paths = find_paths("entry", "sink", graph, max_paths=2, max_depth=4)

    assert len(paths) == 2
    assert all(path[0] == "entry" and path[-1] == "sink" for path in paths)


def test_find_paths_respects_max_path_depth():
    graph = {
        "entry": {"a"},
        "a": {"b"},
        "b": {"sink"},
    }

    assert find_paths("entry", "sink", graph, max_paths=4, max_depth=3) == []
    assert find_paths("entry", "sink", graph, max_paths=4, max_depth=4) == [["entry", "a", "b", "sink"]]


def test_reverse_reachability_filters_impossible_entry_sink_pairs():
    graph = {
        "entry_a": {"helper"},
        "helper": {"sink"},
        "entry_b": {"other"},
        "other": set(),
        "sink": set(),
    }

    reachable = reverse_reachable_nodes("sink", build_reverse_call_graph(graph))

    assert {"entry_a", "helper", "sink"} <= reachable
    assert "entry_b" not in reachable


def test_find_paths_can_prune_branches_that_cannot_reach_sink():
    graph = {
        "entry": {"useful", "dead_a"},
        "useful": {"sink"},
        "dead_a": {"dead_b"},
        "dead_b": {"dead_c"},
        "dead_c": set(),
        "sink": set(),
    }
    reachable = reverse_reachable_nodes("sink", build_reverse_call_graph(graph))

    assert find_paths(
        "entry",
        "sink",
        graph,
        max_paths=4,
        max_depth=8,
        allowed_nodes=reachable,
    ) == [["entry", "useful", "sink"]]


def test_slice_selection_prevents_one_entry_from_consuming_global_budget():
    candidates = [
        _candidate("entry_a", "system", "execution", suffix=str(index))
        for index in range(8)
    ]
    candidates.extend(
        [
            _candidate("entry_b", "strcpy", "memory", suffix="8"),
            _candidate("entry_c", "malloc", "allocation", suffix="9"),
        ]
    )

    selected, summary = select_slices_coverage_aware(candidates, max_slices=3)

    assert {item["entry"] for item in selected} == {"entry_a", "entry_b", "entry_c"}
    assert summary["selected_entry_count"] == 3
    assert summary["entry_coverage_rate"] == 1.0
    assert summary["selected_by_stage"] == {"entry_coverage": 3}


def test_slice_selection_expands_vulnerability_class_before_duplicate_paths():
    candidates = [
        _candidate("entry_a", "system", "execution", vuln_class="command_injection", suffix="1"),
        _candidate("entry_a", "popen", "execution", vuln_class="command_injection", suffix="2"),
        _candidate("entry_a", "open", "file_access", vuln_class="path_traversal", suffix="3"),
        _candidate("entry_b", "strcpy", "memory", vuln_class="memory_corruption", suffix="4"),
    ]

    selected, _ = select_slices_coverage_aware(candidates, max_slices=3)

    assert {item["entry"] for item in selected} == {"entry_a", "entry_b"}
    assert any(item["sink"] == "open" and item["selection"]["stage"] == "class_diversity" for item in selected)
    assert sum(item["sink"] in {"system", "popen"} for item in selected) == 1


def test_classify_function_preserves_on_path_side_effect_helpers():
    label, reason, role = classify_function("unlink_config", entry="handler", sink="system", on_path=True)

    assert label == "non_stub"
    assert role in {"semantic_helper", "state_or_side_effect_helper"}
    assert "state or side-effect" in reason or "source-to-sink" in reason


def test_classify_function_marks_pure_side_effect_helpers_non_stub():
    label, reason, role = classify_function("unlink_tmpfile", entry="handler", sink="system", on_path=True)

    assert label == "non_stub"
    assert role == "state_or_side_effect_helper"
    assert "state or side-effect" in reason


def test_classify_function_stubs_off_path_safe_helpers():
    label, _, role = classify_function("log_debug", entry="handler", sink="system", on_path=False)

    assert label == "stub"
    assert role == "environment_or_cleanup"


def test_classify_function_preserves_semantic_helpers():
    label, _, role = classify_function("parse_request", entry="handler", sink="system", on_path=True)

    assert label == "non_stub"
    assert role == "semantic_helper"


def test_build_agent_input_passes_agent3_bounds():
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent3.json").read_text())
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1],
        "agent_outputs": {
            "agent1_entry_identifier": {
                "output": {"entry_points": [{"name": "handler", "address": "0x1000"}]}
            },
            "agent2_sink_identifier": {
                "output": {"sink_functions": [{"name": "system", "address": "0x2000"}]}
            },
        },
        "max_output_slices": 11,
        "agent3_max_paths_per_sink": 9,
        "agent3_max_path_depth": 27,
    }

    input_data = build_agent_input("agent3_call_graph_slicer", config, state)

    assert input_data["max_output_slices"] == 11
    assert input_data["agent3_max_paths_per_sink"] == 9
    assert input_data["agent3_max_path_depth"] == 27


def test_build_agent_input_filters_agent3_sinks_overlapping_entries_by_name_and_address():
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent3.json").read_text())
    original_sinks = [
        {"name": "soapcgi_main", "address": "0x2000", "category": "firmware_wrapper_sink"},
        {"name": "renamed_entry_wrapper", "address": "0x1000", "category": "firmware_wrapper_sink"},
        {"name": "system", "address": "0x3000", "category": "execution"},
    ]
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1],
        "agent_outputs": {
            "agent1_entry_identifier": {
                "output": {"entry_points": [{"name": "soapcgi_main", "address": "0x1000"}]}
            },
            "agent2_sink_identifier": {
                "output": {"sink_functions": original_sinks}
            },
        },
    }

    input_data = build_agent_input("agent3_call_graph_slicer", config, state)

    assert [s["name"] for s in input_data["sink_functions"]] == ["system"]
    assert "filtered_sink_functions" not in input_data
    assert state["agent_outputs"]["agent2_sink_identifier"]["output"]["sink_functions"] == original_sinks


def test_run_agent3_slicer_passes_configured_bounds(tmp_path, monkeypatch):
    captured = {}

    def fake_run(cmd, capture_output, text, timeout):
        captured["cmd"] = cmd
        agent_dir = tmp_path / "phase" / "agent3_call_graph_slicer"
        agent_dir.mkdir(parents=True, exist_ok=True)
        (agent_dir / "agent3_call_graph_slicer_output.json").write_text(
            json.dumps(
                {
                    "status": "success",
                    "slices": [],
                    "semantic_contracts": [],
                    "slicing_config": {
                        "max_paths_per_sink": 9,
                        "max_path_depth": 27,
                        "max_slices": 11,
                    },
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("pipeline_runner.subprocess.run", fake_run)

    ok, output, _ = run_agent3_slicer(
        {
            "entry_points": [{"name": "handler", "address": "0x1000"}],
            "sink_functions": [{"name": "system", "address": "0x2000"}],
            "ida_export_dir": "/tmp/export",
            "max_output_slices": 11,
            "agent3_max_paths_per_sink": 9,
            "agent3_max_path_depth": 27,
        },
        tmp_path / "phase",
        timeout_seconds=30,
        verbose=False,
    )

    assert ok is True
    assert output["status"] == "success"
    assert "--max-slices" in captured["cmd"]
    assert captured["cmd"][captured["cmd"].index("--max-slices") + 1] == "11"
    assert captured["cmd"][captured["cmd"].index("--max-paths-per-sink") + 1] == "9"
    assert captured["cmd"][captured["cmd"].index("--max-path-depth") + 1] == "27"


def test_run_agent3_slicer_writes_filtered_sink_audit(tmp_path, monkeypatch):
    def fake_run(cmd, capture_output, text, timeout):
        agent_dir = tmp_path / "phase" / "agent3_call_graph_slicer"
        agent_dir.mkdir(parents=True, exist_ok=True)
        (agent_dir / "agent3_call_graph_slicer_output.json").write_text(
            json.dumps({"status": "success", "slices": [], "semantic_contracts": []}),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("pipeline_runner.subprocess.run", fake_run)

    ok, _, _ = run_agent3_slicer(
        {
            "entry_points": [{"name": "handler", "address": "0x1000"}],
            "sink_functions": [{"name": "system", "address": "0x2000"}],
            "filtered_sink_functions": [
                {
                    "name": "handler",
                    "address": "0x1000",
                    "filter_reason": "sink overlaps Agent1 entry point",
                }
            ],
            "ida_export_dir": "/tmp/export",
        },
        tmp_path / "phase",
        timeout_seconds=30,
        verbose=False,
    )

    sink_input = json.loads(
        (tmp_path / "phase" / "agent3_call_graph_slicer" / "agent3_sink_functions_input.json").read_text()
    )
    assert ok is True
    assert sink_input["sink_functions"][0]["name"] == "system"
    assert "filtered_sink_functions" not in sink_input
