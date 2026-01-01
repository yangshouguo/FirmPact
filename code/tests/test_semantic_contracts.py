import json
import os
import shutil
import subprocess
from pathlib import Path

import pipeline_runner

from pipeline_runner import (
    _build_vulnerability_evidence,
    build_campaign_target_state,
    build_prompt_budget_report,
    build_agent_input,
    build_semantic_evidence_bundle,
    load_or_initialize_campaign_target,
    load_pipeline_config,
    merge_agent35_batch_outputs,
    parse_libfuzzer_done_seconds,
    rank_contract_candidates,
    run_campaign_target_phases,
    run_agent2_sink_identifier,
    run_agent45_state_modeler,
    run_agent8_fuzzer_runner,
    select_campaign_contracts,
    summarize_campaign_target,
    summarize_campaigns,
    summarize_campaign_phases,
    sync_contract_quality_from_output,
    update_parent_campaign_phase_status,
)
from semantic_contracts import (
    _resolve_reconstruction_source_files,
    build_contracts_from_state,
    build_semantic_contract,
    merge_semantic_enrichments,
    run_harness_gate,
    run_campaign_gate,
    run_compilation_gate,
    run_reconstruction_gate,
    run_slicing_gate,
    run_state_model_gate,
    update_contracts_from_reconstruction,
)


def _slice():
    return {
        "entry": "cgibin_main",
        "sink": "system",
        "path": ["cgibin_main", "parse_request", "system"],
        "path_nodes": [
            {"index": 0, "name": "cgibin_main", "addr": "0x1000", "role": "entry"},
            {"index": 1, "name": "parse_request", "addr": "0x1100", "role": "intermediate"},
            {"index": 2, "name": "system", "addr": "0x2000", "role": "sink"},
        ],
        "call_edges": [
            {"caller": "cgibin_main", "callee": "parse_request"},
            {"caller": "parse_request", "callee": "system"},
        ],
        "semantic_relevance": {
            "functions": [
                {
                    "name": "cgibin_main",
                    "label": "non_stub",
                    "role": "entry",
                    "reason": "entry controls routing",
                },
                {
                    "name": "parse_request",
                    "label": "non_stub",
                    "role": "semantic_helper",
                    "reason": "parser controls attacker data",
                },
                {
                    "name": "system",
                    "label": "non_stub",
                    "role": "sink",
                    "reason": "security sink",
                },
                {
                    "name": "log_debug",
                    "label": "stub",
                    "role": "environment_or_cleanup",
                    "reason": "logging only",
                },
            ]
        },
    }


def _attach_llm_validation(
    output,
    status="pass",
    violations=None,
    source_to_sink_complete=True,
    campaign_eligible=True,
    semantic_gap=False,
    fidelity="real_no_stubs",
    critical_semantic_stubs=None,
    semantic_gap_kind=None,
):
    violations = list(violations or [])
    critical_semantic_stubs = list(critical_semantic_stubs or [])
    if semantic_gap_kind is None:
        semantic_gap_kind = "campaign_blocking_semantic_gap" if semantic_gap else "none"
    if status == "fail":
        source_to_sink_complete = False
        campaign_eligible = False
        semantic_gap = True
        semantic_gap_kind = "campaign_blocking_semantic_gap"
        if fidelity != "failed":
            fidelity = "semantic_gap_target"
    output["llm_reconstruction_validation"] = {
        "status": status,
        "summary": "mock validator result",
        "rule_results": [{"rule": "mock", "status": status, "findings": violations}],
        "violations": violations,
        "repair_hints": violations,
        "semantic_equivalence_notes": [],
        "source_to_sink_complete": source_to_sink_complete,
        "campaign_eligible": campaign_eligible,
        "semantic_gap": semantic_gap,
        "semantic_gap_kind": semantic_gap_kind,
        "critical_semantic_stubs": critical_semantic_stubs,
        "fidelity": fidelity,
    }
    compiler_status = "pass"
    output["agent4_compile_check"] = {
        "status": compiler_status,
        "warnings": [],
        "stderr_tail": "",
        "source_resolution": {
            "source_files_original": list(output.get("source_files") or []),
            "source_files_resolved": list(output.get("source_files") or []),
            "source_files_missing": [],
            "source_files_ambiguous": [],
            "source_resolution_status": "pass",
        },
    }
    blocking_findings = []
    if status != "pass" and not violations:
        blocking_findings.append({
            "code": "agent4_evaluator_status_not_pass",
            "message": f"Agent4 evaluator returned status {status!r}; only 'pass' can pass the combined gate.",
        })
    if status == "pass" and not source_to_sink_complete:
        blocking_findings.append({
            "code": "evaluator_inconsistent_fields",
            "message": "status_pass_requires_source_to_sink_complete_true",
        })
    if status == "pass" and semantic_gap and semantic_gap_kind != "non_blocking_dependency_gap":
        blocking_findings.append({
            "code": "evaluator_inconsistent_fields",
            "message": "status_pass_requires_no_campaign_blocking_semantic_gap",
        })
    if status == "pass" and critical_semantic_stubs:
        blocking_findings.append({
            "code": "evaluator_inconsistent_fields",
            "message": "status_pass_requires_no_critical_semantic_stubs",
        })
    for violation in violations:
        blocking_findings.append({
            "code": str(violation).split(":", 1)[0] or "agent4_evaluator_violation",
            "message": str(violation),
        })
    output["agent4_combined_validation"] = {
        "status": "fail" if blocking_findings else "pass",
        "evaluator_status": status,
        "compiler_status": compiler_status,
        "blocking_findings": blocking_findings,
        "diagnostic_findings": [],
        "repair_hints": list(violations),
        "evaluator_violations": list(violations),
        "evaluator_rule_results": list(output["llm_reconstruction_validation"]["rule_results"]),
        "compiler_command": [],
        "compiler_diagnostics": [],
        "compiler_stderr_tail": "",
        "source_resolution": output["agent4_compile_check"]["source_resolution"],
    }
    return output


def _rankable_slice(entry, sink, path, receiver="http", category="execution", danger="critical", low=False):
    reason = (
        f"{receiver} externally reachable request handler"
        if receiver not in {"internal", "unknown"}
        else "internal helper without external receiver evidence"
    )
    entry_address = hex(0x1000 + sum((index + 1) * ord(char) for index, char in enumerate(entry)) * 0x10)
    item = {
        "entry": entry,
        "sink": sink,
        "path": path,
        "path_nodes": [
            {"index": i, "name": name, "addr": entry_address if i == 0 else hex(0x2000 + i * 0x100), "role": "entry" if i == 0 else ("sink" if i == len(path) - 1 else "intermediate")}
            for i, name in enumerate(path)
        ],
        "call_edges": [
            {"caller": path[i], "callee": path[i + 1]}
            for i in range(len(path) - 1)
        ],
        "semantic_relevance": {
            "functions": [
                {
                    "name": name,
                    "label": "non_stub",
                    "role": "entry" if i == 0 else ("sink" if i == len(path) - 1 else "semantic_helper"),
                    "reason": "on source-to-sink path",
                }
                for i, name in enumerate(path)
            ]
        },
    }
    contract = build_semantic_contract(
        item,
        {
            entry: {
                "name": entry,
                "address": entry_address,
                "receiver": receiver,
                "reason": reason,
                "is_low_priority": low,
            }
        },
        {
            sink: {
                "name": sink,
                "address": "0x2000",
                "category": category,
                "danger_level": danger,
            }
        },
    )
    item["source_to_sink_contract"] = contract
    item["slice_id"] = f"slice_{entry}_{sink}"
    return item, contract


def test_agent2_sink_taxonomy_emits_vulnerability_evidence(tmp_path):
    export = tmp_path / "export"
    export.mkdir()
    (export / "imports.txt").write_text(
        "\n".join(
            [
                "# Imports",
                "0x1000:system",
                "0x1004:open",
                "0x1008:nvram_set",
                "0x100c:connect",
                "0x1010:syslog",
                "0x1014:not_a_sink",
            ]
        ),
        encoding="utf-8",
    )

    ok, output, _ = run_agent2_sink_identifier({"ida_export_dir": str(export)})

    assert ok is True
    sinks = {s["name"]: s for s in output["sink_functions"]}
    assert sinks["system"]["vulnerability_classes"] == ["command_injection"]
    assert "path_traversal" in sinks["open"]["vulnerability_classes"]
    assert sinks["nvram_set"]["vulnerability_classes"] == ["config_tampering"]
    assert sinks["connect"]["vulnerability_classes"] == ["ssrf_network_side_effect"]
    assert "format_string" in sinks["syslog"]["vulnerability_classes"]
    assert "not_a_sink" not in sinks
    assert sinks["system"]["sink_evidence"][0]["source"] == "imports.txt"


def test_agent2_detects_firmware_wrapper_sink_from_decompile_callsite(tmp_path):
    export = tmp_path / "export"
    decompile = export / "decompile"
    decompile.mkdir(parents=True)
    (export / "imports.txt").write_text("0x2000:system\n", encoding="utf-8")
    (decompile / "401000.c").write_text(
        """
        /*
         * func-name: run_cmd_wrapper
         * func-address: 0x401000
         */
        int run_cmd_wrapper(char *cmd) { return system(cmd); }
        """,
        encoding="utf-8",
    )

    ok, output, _ = run_agent2_sink_identifier({"ida_export_dir": str(export)})

    assert ok is True
    wrapper = next(s for s in output["sink_functions"] if s["name"] == "run_cmd_wrapper")
    assert wrapper["category"] == "firmware_wrapper_sink"
    assert wrapper["wrapped_sink"] == "system"
    assert wrapper["vulnerability_classes"] == ["command_injection"]
    assert wrapper["sink_evidence"][0]["source"] == "decompile_callsite"
    assert wrapper["sink_evidence"][0]["confidence"] == "medium"


def test_build_semantic_contract_records_obligations_and_input_channel():
    contract = build_semantic_contract(
        _slice(),
        {
            "cgibin_main": {
                "name": "cgibin_main",
                "address": "0x1000",
                "receiver": "http",
                "reason": "CGI request handler",
            }
        },
        {
            "system": {
                "name": "system",
                "address": "0x2000",
                "category": "execution",
                "danger_level": "critical",
                "vulnerability_classes": ["command_injection"],
                "observation_policy": "intercept_and_record_argument",
                "evidence_requirements": ["sink_invoked", "sink_argument_contains_fuzz_bytes"],
                "harness_guidance": ["hook_execution_sink"],
                "seed_tags": ["shell_metacharacters"],
            }
        },
    )

    obligations = {o["function"]: o["obligation"] for o in contract["semantic_obligations"]}
    assert contract["contract_id"].startswith("contract_")
    assert contract["entry"]["name"] == "cgibin_main"
    assert contract["sink"]["name"] == "system"
    assert contract["call_path"] == ["cgibin_main", "parse_request", "system"]
    assert contract["binary_evidence"]["sink"]["vulnerability_classes"] == ["command_injection"]
    assert "sink_argument_contains_fuzz_bytes" in contract["binary_evidence"]["sink"]["evidence_requirements"]
    assert "hook_execution_sink" in contract["binary_evidence"]["sink"]["harness_guidance"]
    assert obligations["cgibin_main"] == "preserve"
    assert obligations["parse_request"] == "preserve"
    assert obligations["system"] == "preserve"
    assert obligations["log_debug"] == "safely_stub"
    assert contract["input_channel"]["kind"] == "http_like_environment"


def test_slicing_gate_requires_contracts_with_preservation_obligation():
    state = {
        "agent_outputs": {
            "agent1_entry_identifier": {
                "output": {"entry_points": [{"name": "cgibin_main", "receiver": "http"}]}
            },
            "agent2_sink_identifier": {
                "output": {"sink_functions": [{"name": "system", "danger_level": "critical"}]}
            },
            "agent3_call_graph_slicer": {"output": {"slices": [_slice()]}},
        }
    }
    state["semantic_contracts"] = build_contracts_from_state(state)

    result = run_slicing_gate(state)

    assert result["status"] == "pass"
    assert result["evidence"]["contract_count"] == 1


def test_slicing_gate_accepts_entry_function_as_firmware_wrapper_sink():
    contract = build_semantic_contract(
        {
            "entry": "soapcgi_main",
            "sink": "soapcgi_main",
            "path": ["soapcgi_main"],
            "path_nodes": [{"index": 0, "name": "soapcgi_main", "addr": "0x1000", "role": "entry"}],
            "call_edges": [],
            "semantic_relevance": {
                "functions": [
                    {
                        "name": "soapcgi_main",
                        "label": "non_stub",
                        "role": "entry",
                        "reason": "entry function wraps a security sink",
                    }
                ]
            },
        },
        {"soapcgi_main": {"name": "soapcgi_main", "address": "0x1000", "receiver": "http"}},
        {
            "soapcgi_main": {
                "name": "soapcgi_main",
                "address": "0x1000",
                "category": "firmware_wrapper_sink",
                "danger_level": "critical",
                "wrapped_sink": "system",
            }
        },
    )

    result = run_slicing_gate({"semantic_contracts": [contract]})

    assert result["status"] == "pass"
    assert result["evidence"]["incoherent_contracts"] == []


def test_reconstruction_gate_ignores_agent4_self_reported_stubs(tmp_path):
    source = tmp_path / "cgibin_main.c"
    source.write_text("int cgibin_main(void) { return 0; }\n")
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": ["parse_request"],
    }
    _attach_llm_validation(output)

    update_contracts_from_reconstruction(state, output)
    result = run_reconstruction_gate(state, output)

    assert result["status"] == "pass"
    assert state["semantic_contracts"][0]["quality"]["fidelity"] == "real_no_stubs"
    assert state["semantic_contracts"][0]["quality"]["campaign_eligible"] is True
    assert "parse_request" not in " ".join(result["reasons"])


def test_reconstruction_gate_downgrades_campaign_blocking_stubs(tmp_path):
    source = tmp_path / "cgibin_main.c"
    source.write_text("int cgibin_main(void) { return 0; }\n")
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": True,
        "campaign_eligible": False,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": ["parse_request"],
    }
    _attach_llm_validation(
        output,
        status="pass",
        campaign_eligible=False,
        semantic_gap=True,
        fidelity="semantic_gap_target",
        critical_semantic_stubs=["parse_request"],
        semantic_gap_kind="campaign_blocking",
    )

    update_contracts_from_reconstruction(state, output)
    result = run_reconstruction_gate(state, output)

    assert result["status"] == "fail"
    assert state["semantic_contracts"][0]["quality"]["fidelity"] == "semantic_gap_target"
    assert state["semantic_contracts"][0]["quality"]["campaign_eligible"] is False
    assert "parse_request" in " ".join(result["reasons"])


def test_reconstruction_gate_fails_uninitialized_cleanup_pointer(tmp_path):
    if not shutil.which("clang"):
        return
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        """
        #include <stdlib.h>
        int cgibin_main(int fail) {
          void *session_obj;
          if (fail)
            goto send_error;
          session_obj = malloc(8);
        send_error:
          if (session_obj)
            free(session_obj);
          return fail ? -1 : 0;
        }
        """,
        encoding="utf-8",
    )
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="fail", violations=["clang_uninitialized_cleanup_or_use_before_init"])

    result = run_reconstruction_gate(state, output)
    update_contracts_from_reconstruction(state, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert output["fidelity"] == "semantic_gap_target"
    assert "clang_uninitialized_cleanup_or_use_before_init" in output["reconstruction_fidelity"]["violations"]
    assert state["semantic_contracts"][0]["quality"]["campaign_eligible"] is False


def test_reconstruction_gate_disables_campaign_for_constant_sink_argument_without_fidelity_fail(tmp_path):
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        """
        int lxmldbc_system(const char *cmd);
        int cgibin_main(void) {
          return lxmldbc_system("/etc/scripts/dbsave.sh");
        }
        """,
        encoding="utf-8",
    )
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
        "reconstruction_fidelity": {
            "control_flow_preserved": True,
            "definite_assignment_passed": True,
            "cleanup_state_preserved": True,
            "callsite_parity_preserved": True,
            "literal_parity_preserved": True,
            "dataflow_influence_status": "constant_sink_argument",
            "violations": [],
        },
    }
    _attach_llm_validation(
        output,
        status="pass",
        campaign_eligible=False,
        source_to_sink_complete=False,
        semantic_gap=True,
        fidelity="semantic_gap_target",
    )

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert output["reconstruction_fidelity"]["status"] == "fail"
    assert "evaluator_inconsistent_fields" in " ".join(output["reconstruction_fidelity"]["violations"])
    assert "source_to_sink_complete" in " ".join(result["reasons"])


def test_reconstruction_source_resolver_finds_relative_phase04_source(tmp_path):
    contract_dir = tmp_path / "contract"
    phase04 = contract_dir / "phase_04"
    phase04.mkdir(parents=True)
    source = phase04 / "pigwidgeoncgi_main.c"
    source.write_text("int pigwidgeoncgi_main(void) { return 0; }\n", encoding="utf-8")

    result = _resolve_reconstruction_source_files(
        {"output_dir": str(contract_dir)},
        {"source_files": ["pigwidgeoncgi_main.c"]},
    )

    assert result["source_resolution_status"] == "pass"
    assert result["source_files_resolved"] == [str(source.resolve())]
    assert result["source_files_missing"] == []
    assert result["source_files_ambiguous"] == []


def test_reconstruction_source_resolver_preserves_absolute_path(tmp_path):
    source = tmp_path / "absolute.c"
    source.write_text("int f(void) { return 0; }\n", encoding="utf-8")

    result = _resolve_reconstruction_source_files(
        {"output_dir": str(tmp_path / "contract")},
        {"source_files": [str(source)]},
    )

    assert result["source_resolution_status"] == "pass"
    assert result["source_files_resolved"] == [str(source.resolve())]


def test_reconstruction_source_resolver_reports_ambiguous_phase_match(tmp_path):
    contract_dir = tmp_path / "contract"
    for phase in ("phase_03", "phase_05"):
        phase_dir = contract_dir / phase
        phase_dir.mkdir(parents=True)
        (phase_dir / "same.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")

    result = _resolve_reconstruction_source_files(
        {"output_dir": str(contract_dir)},
        {"source_files": ["same.c"]},
    )

    assert result["source_resolution_status"] == "ambiguous"
    assert result["source_files_resolved"] == []
    assert result["source_files_missing"] == []
    assert result["source_files_ambiguous"][0]["source_file"] == "same.c"
    assert len(result["source_files_ambiguous"][0]["candidates"]) == 2


def test_reconstruction_source_resolver_reports_missing_source(tmp_path):
    result = _resolve_reconstruction_source_files(
        {"output_dir": str(tmp_path / "contract")},
        {"source_files": ["missing.c"]},
    )

    assert result["source_resolution_status"] == "failed"
    assert result["source_files_resolved"] == []
    assert result["source_files_missing"] == ["missing.c"]


def test_reconstruction_gate_resolves_relative_phase04_sources_for_label_check(tmp_path):
    contract_dir = tmp_path / "contract"
    phase04 = contract_dir / "phase_04"
    phase04.mkdir(parents=True)
    original = tmp_path / "1000.c"
    text = """
        int pigwidgeoncgi_main(int x) {
          int v4;
          int v5;
          int v6;
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          v4 = 0;
          v5 = -1;
          v6 = 0;
          goto LABEL_48;
        LABEL_48:
          return v5;
        }
        """
    original.write_text(text, encoding="utf-8")
    source = phase04 / "pigwidgeoncgi_main.c"
    source.write_text(text, encoding="utf-8")
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "pigwidgeoncgi_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )
    state = {"output_dir": str(contract_dir), "semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": ["pigwidgeoncgi_main.c"],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output)

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "pass"
    assert output["source_files"] == [str(source.resolve())]
    assert result["evidence"]["existing_source_files"] == [str(source.resolve())]
    assert result["evidence"]["source_resolution"]["source_files_original"] == ["pigwidgeoncgi_main.c"]
    assert output["reconstruction_fidelity"]["llm_validator"] is True
    assert output["reconstruction_fidelity"]["violations"] == []


def test_reconstruction_gate_source_resolution_failure_skips_label_false_violations(tmp_path):
    original = tmp_path / "1000.c"
    original.write_text(
        """
        int pigwidgeoncgi_main(int x) {
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          return -1;
        }
        """,
        encoding="utf-8",
    )
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "pigwidgeoncgi_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )
    state = {"output_dir": str(tmp_path / "contract"), "semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": ["missing.c"],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="fail", violations=["source_file_resolution_failed"])

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "fail"
    assert any("source file resolution" in reason.lower() for reason in result["reasons"])
    assert output["campaign_eligible"] is False
    assert output["reconstruction_fidelity"]["violations"] == ["source_file_resolution_failed"]
    assert not any(
        item.startswith("missing_required_label_block")
        for item in output["reconstruction_fidelity"]["violations"]
    )


def test_control_flow_evidence_collector_extracts_required_label_blocks(tmp_path):
    original = tmp_path / "1000.c"
    original.write_text(
        """
        int cgibin_main(int x) {
          int v4;
          int v5;
          int v6;
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          v4 = 0;
          v5 = -1;
          v6 = 0;
          goto LABEL_48;
        LABEL_48:
          return v5;
        }
        """,
        encoding="utf-8",
    )

    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )

    blocks = {
        block["label"]: block
        for fn in evidence["functions"]
        for block in fn["required_label_blocks"]
    }
    assert "LABEL_10" in blocks
    assert "LABEL_48" in blocks
    assert {"variable": "v4", "value": "0", "statement": "v4 = 0;"} in blocks["LABEL_10"]["key_assignments"]
    assert {"variable": "v5", "value": "-1", "statement": "v5 = -1;"} in blocks["LABEL_10"]["key_assignments"]
    assert {"variable": "v6", "value": "0", "statement": "v6 = 0;"} in blocks["LABEL_10"]["key_assignments"]
    assert "LABEL_48" in blocks["LABEL_10"]["goto_targets"]


def test_reconstruction_gate_fails_missing_required_label_block(tmp_path):
    original = tmp_path / "1000.c"
    original.write_text(
        """
        int cgibin_main(int x) {
          int v4;
          int v5;
          int v6;
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          v4 = 0;
          v5 = -1;
          v6 = 0;
          goto LABEL_48;
        LABEL_48:
          return v5;
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        """
        int cgibin_main(int x) {
          if (x)
            goto LABEL_10;
          return 0;
        }
        """,
        encoding="utf-8",
    )
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="fail", violations=["missing_required_label_block:LABEL_10"])

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "fail"
    assert "missing_required_label_block:LABEL_10" in output["reconstruction_fidelity"]["violations"]


def test_reconstruction_gate_accepts_llm_structured_equivalence_despite_label_gap(tmp_path):
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        """
        int cgibin_main(int x) {
          if (x)
            return -1;
          return 0;
        }
        """,
        encoding="utf-8",
    )
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(
        output,
        status="pass",
        source_to_sink_complete=True,
        campaign_eligible=True,
        semantic_gap=False,
        fidelity="real_no_stubs",
    )
    output["llm_reconstruction_validation"]["semantic_equivalence_notes"] = [
        "LABEL_10 was converted into an equivalent structured early return."
    ]

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "pass"
    assert output["campaign_eligible"] is True
    assert output["reconstruction_fidelity"]["llm_validator"] is True


def test_reconstruction_gate_fails_missing_required_label_statement(tmp_path):
    original = tmp_path / "1000.c"
    original.write_text(
        """
        int cgibin_main(int x) {
          int v4;
          int v5;
          int v6;
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          v4 = 0;
          v5 = -1;
          v6 = 0;
          goto LABEL_48;
        LABEL_48:
          return v5;
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        """
        int cgibin_main(int x) {
          int v4;
          int v5;
          int v6;
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          v4 = 0;
          v5 = -1;
          goto LABEL_48;
        LABEL_48:
          return v5;
        }
        """,
        encoding="utf-8",
    )
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(
        output,
        status="fail",
        violations=["label_block_statement_missing:LABEL_10:assignment:v6 = 0"],
    )

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "fail"
    assert any(
        item.startswith("label_block_statement_missing:LABEL_10:assignment:v6 = 0")
        for item in output["reconstruction_fidelity"]["violations"]
    )


def test_reconstruction_gate_passes_preserved_required_label_block(tmp_path):
    original = tmp_path / "1000.c"
    source = tmp_path / "cgibin_main.c"
    text = """
        int cgibin_main(int x) {
          int v4;
          int v5;
          int v6;
          if (x)
            goto LABEL_10;
          return 0;
        LABEL_10:
          v4 = 0;
          v5 = -1;
          v6 = 0;
          goto LABEL_48;
        LABEL_48:
          return v5;
        }
        """
    original.write_text(text, encoding="utf-8")
    source.write_text(text, encoding="utf-8")
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output)

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "pass"
    assert output["reconstruction_fidelity"]["llm_validator"] is True
    assert output["reconstruction_fidelity"]["violations"] == []


def test_reconstruction_gate_scopes_labels_to_required_function(tmp_path):
    original_one = tmp_path / "1000.c"
    original_two = tmp_path / "2000.c"
    original_one.write_text(
        "int first(int x) { if (x) goto LABEL_10; return 0;\nLABEL_10:\nreturn -1; }\n",
        encoding="utf-8",
    )
    original_two.write_text(
        "int second(int x) { if (x) goto LABEL_10; return 0;\nLABEL_10:\nreturn -2; }\n",
        encoding="utf-8",
    )
    source = tmp_path / "generated.c"
    source.write_text(
        """
        int first(int x) { if (x) goto LABEL_10; return 0; }
        int second(int x) { if (x) goto LABEL_10; return 0;
        LABEL_10:
          return -2; }
        """,
        encoding="utf-8",
    )
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [
            {"function": "first", "addr": "0x1000", "role": "entry", "path": str(original_one)},
            {"function": "second", "addr": "0x2000", "role": "path_function", "path": str(original_two)},
        ]
    )
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(
        output,
        status="fail",
        violations=["missing_required_label_block:LABEL_10", "missing_goto_target:first:LABEL_10"],
    )

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "fail"
    assert "missing_goto_target:first:LABEL_10" in output["reconstruction_fidelity"]["violations"]


def test_reconstruction_gate_hard_fails_any_clang_syntax_error(tmp_path):
    original = tmp_path / "1000.c"
    original.write_text("int cgibin_main(void) { return 0; }\n", encoding="utf-8")
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        "int cgibin_main(void) { return undeclared_firmware_helper(); }\n",
        encoding="utf-8",
    )
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}]
    )
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="fail", violations=["clang_syntax_failed"])

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "fail"
    assert "clang_syntax_failed" in output["reconstruction_fidelity"]["violations"]


def test_reconstruction_gate_requires_path_function_definition(tmp_path):
    original = tmp_path / "2000.c"
    original.write_text("int parse_request(void) { return 1; }\n", encoding="utf-8")
    source = tmp_path / "generated.c"
    source.write_text(
        "extern int parse_request(void);\nint cgibin_main(void) { return parse_request(); }\n",
        encoding="utf-8",
    )
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(
        [{"function": "parse_request", "addr": "0x2000", "role": "path_function", "path": str(original)}]
    )
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="fail", violations=["missing_required_function_definition:parse_request"])

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "fail"
    assert "missing_required_function_definition:parse_request" in output["reconstruction_fidelity"]["violations"]


def test_agent4_repair_loop_accepts_source_edit_even_when_repair_json_fails(tmp_path, monkeypatch):
    original = tmp_path / "1000.c"
    original.write_text(
        "int cgibin_main(int x) { if (x) goto LABEL_10; return 0;\nLABEL_10:\nreturn -1; }\n",
        encoding="utf-8",
    )
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        "int cgibin_main(int x) { if (x) goto LABEL_10; return 0; }\n",
        encoding="utf-8",
    )
    decompile_files = [
        {"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}
    ]
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(decompile_files)
    input_data = {
        "output_dir": str(tmp_path),
        "decompile_files": decompile_files,
        "reconstruction_control_flow_evidence": evidence,
    }
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
        "reconstruction_fidelity": {"violations": []},
    }
    calls = []
    validation_calls = []

    def fake_validation(**kwargs):
        validation_calls.append(kwargs)
        if kwargs["validation_index"] == 0:
            return {
                "status": "fail",
                "violations": ["missing_required_label_block:LABEL_10"],
                "repair_hints": ["restore LABEL_10 block"],
                "rule_results": [],
                "semantic_equivalence_notes": [],
                "source_to_sink_complete": False,
                "campaign_eligible": False,
                "semantic_gap": True,
                "fidelity": "semantic_gap_target",
                "artifact_paths": {"validation_output": str(kwargs["validation_dir"] / "validation_output.json")},
            }
        validation_path = kwargs["validation_dir"] / "validation_output.json"
        kwargs["validation_dir"].mkdir(parents=True, exist_ok=True)
        validation_path.write_text("{}", encoding="utf-8")
        return {
            "status": "pass",
            "violations": [],
            "repair_hints": [],
            "rule_results": [],
            "semantic_equivalence_notes": [],
            "source_to_sink_complete": True,
            "campaign_eligible": True,
            "semantic_gap": False,
            "fidelity": "real_no_stubs",
            "artifact_paths": {"validation_output": str(validation_path)},
        }

    def fake_call_claude_agent(**kwargs):
        calls.append(kwargs)
        hints = kwargs["input_data"]["recovery_hints"]
        assert hints["edit_existing_files_only"] is True
        assert "restore LABEL_10 block" in hints["repair_hints"]
        source.write_text(
            "int cgibin_main(int x) { if (x) goto LABEL_10; return 0;\nLABEL_10:\nreturn -1; }\n",
            encoding="utf-8",
        )
        return False, {"error": "invalid repair JSON"}, "edited source but emitted invalid JSON"

    monkeypatch.setattr(pipeline_runner, "_run_agent4_llm_validation", fake_validation)
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent4_compile_check",
        lambda pipeline_state, output: {"status": "pass", "warnings": [], "stderr_tail": ""},
    )
    monkeypatch.setattr(pipeline_runner, "call_claude_agent", fake_call_claude_agent)
    monkeypatch.setattr(pipeline_runner, "_agent4_repair_config", lambda: (2, 30))

    success, repaired, _ = pipeline_runner._run_agent4_reconstruction_repair_loop(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        task_prompt="repair",
        input_data=input_data,
        pipeline_state={"output_dir": str(tmp_path)},
        agent_dir=tmp_path / "agent4",
        initial_success=True,
        initial_output=output,
        initial_raw="initial",
        verbose=False,
    )

    assert success is True
    assert len(calls) == 1
    assert len(validation_calls) == 2
    assert repaired["reconstruction_repair"]["status"] == "repaired"
    assert repaired["reconstruction_repair"]["attempt_count"] == 1
    assert repaired["reconstruction_repair"]["remaining_violations"] == []
    assert repaired["reconstruction_fidelity"]["status"] == "pass"
    assert (tmp_path / "agent4" / "repair_01" / "agent4_validation_01" / "validation_output.json").exists()


def test_agent4_repair_loop_exhausts_without_source_change(tmp_path, monkeypatch):
    original = tmp_path / "1000.c"
    original.write_text(
        "int cgibin_main(int x) { if (x) goto LABEL_10; return 0;\nLABEL_10:\nreturn -1; }\n",
        encoding="utf-8",
    )
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        "int cgibin_main(int x) { if (x) goto LABEL_10; return 0; }\n",
        encoding="utf-8",
    )
    decompile_files = [
        {"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}
    ]
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(decompile_files)
    input_data = {
        "output_dir": str(tmp_path),
        "decompile_files": decompile_files,
        "reconstruction_control_flow_evidence": evidence,
    }
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
        "reconstruction_fidelity": {"violations": []},
    }

    def always_fail_validation(**kwargs):
        return {
            "status": "fail",
            "violations": ["missing_required_label_block:LABEL_10"],
            "repair_hints": ["restore LABEL_10 block"],
            "rule_results": [],
            "semantic_equivalence_notes": [],
            "source_to_sink_complete": False,
            "campaign_eligible": False,
            "semantic_gap": True,
            "fidelity": "semantic_gap_target",
            "artifact_paths": {"validation_output": str(kwargs["validation_dir"] / "validation_output.json")},
        }

    monkeypatch.setattr(pipeline_runner, "_run_agent4_llm_validation", always_fail_validation)
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent4_compile_check",
        lambda pipeline_state, output: {"status": "pass", "warnings": [], "stderr_tail": ""},
    )
    monkeypatch.setattr(pipeline_runner, "call_claude_agent", lambda **kwargs: (False, {"error": "no edit"}, ""))
    monkeypatch.setattr(pipeline_runner, "_agent4_repair_config", lambda: (2, 30))

    success, repaired, _ = pipeline_runner._run_agent4_reconstruction_repair_loop(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        task_prompt="repair",
        input_data=input_data,
        pipeline_state={"output_dir": str(tmp_path)},
        agent_dir=tmp_path / "agent4",
        initial_success=True,
        initial_output=output,
        initial_raw="initial",
        verbose=False,
    )

    assert success is False
    assert repaired["status"] == "failed"
    assert repaired["campaign_eligible"] is False
    assert repaired["reconstruction_repair"]["status"] == "repair_exhausted"
    assert repaired["reconstruction_repair"]["attempt_count"] == 2
    assert "missing_required_label_block:LABEL_10" in repaired["reconstruction_repair"]["remaining_violations"]


def test_agent4_repair_loop_skips_llm_for_valid_source(tmp_path, monkeypatch):
    original = tmp_path / "1000.c"
    source = tmp_path / "cgibin_main.c"
    text = "int cgibin_main(void) { return 0; }\n"
    original.write_text(text, encoding="utf-8")
    source.write_text(text, encoding="utf-8")
    decompile_files = [
        {"function": "cgibin_main", "addr": "0x1000", "role": "entry", "path": str(original)}
    ]
    evidence = pipeline_runner.collect_reconstruction_control_flow_evidence(decompile_files)
    input_data = {
        "output_dir": str(tmp_path),
        "decompile_files": decompile_files,
        "reconstruction_control_flow_evidence": evidence,
    }
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_control_flow_evidence": evidence,
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
        "reconstruction_fidelity": {"violations": []},
    }

    validation_calls = []

    def pass_validation(**kwargs):
        validation_calls.append(kwargs)
        return {
            "status": "pass",
            "violations": [],
            "repair_hints": [],
            "rule_results": [],
            "semantic_equivalence_notes": [],
            "source_to_sink_complete": True,
            "campaign_eligible": True,
            "semantic_gap": False,
            "fidelity": "real_no_stubs",
            "artifact_paths": {"validation_output": str(kwargs["validation_dir"] / "validation_output.json")},
        }

    def unexpected_call(**kwargs):
        raise AssertionError("valid reconstruction must not call repair LLM")

    monkeypatch.setattr(pipeline_runner, "_run_agent4_llm_validation", pass_validation)
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent4_compile_check",
        lambda pipeline_state, output: {"status": "pass", "warnings": [], "stderr_tail": ""},
    )
    monkeypatch.setattr(pipeline_runner, "call_claude_agent", unexpected_call)

    success, validated, _ = pipeline_runner._run_agent4_reconstruction_repair_loop(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        task_prompt="repair",
        input_data=input_data,
        pipeline_state={"output_dir": str(tmp_path)},
        agent_dir=tmp_path / "agent4",
        initial_success=True,
        initial_output=output,
        initial_raw="initial",
        verbose=False,
    )

    assert success is True
    assert len(validation_calls) == 1
    assert validated["reconstruction_repair"]["status"] == "not_needed"
    assert validated["reconstruction_repair"]["attempt_count"] == 0


def test_agent4_repair_loop_uses_compiler_failure_feedback(tmp_path, monkeypatch):
    source = tmp_path / "servicecgi_main.c"
    source.write_text("int servicecgi_main(void) { result = 1; return result; }\n", encoding="utf-8")
    input_data = {
        "output_dir": str(tmp_path),
        "decompile_files": [],
    }
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
        "reconstruction_fidelity": {"violations": []},
    }
    compile_statuses = [
        {
            "status": "failed",
            "warnings": ["servicecgi_main.c:1:29: error: use of undeclared identifier 'result'"],
            "stderr_tail": "error: use of undeclared identifier 'result'",
            "command": ["clang", "-fsyntax-only", str(source)],
        },
        {"status": "pass", "warnings": [], "stderr_tail": "", "command": ["clang", "-fsyntax-only", str(source)]},
    ]
    validation_calls = []
    repair_calls = []

    def pass_validation(**kwargs):
        validation_calls.append(kwargs)
        return {
            "status": "pass",
            "violations": [],
            "repair_hints": [],
            "rule_results": [],
            "semantic_equivalence_notes": [],
            "source_to_sink_complete": True,
            "campaign_eligible": True,
            "semantic_gap": False,
            "fidelity": "real_no_stubs",
            "artifact_paths": {"validation_output": str(kwargs["validation_dir"] / "validation_output.json")},
        }

    def fake_compile_check(pipeline_state, output):
        return compile_statuses.pop(0)

    def fake_repair_call(**kwargs):
        repair_calls.append(kwargs)
        hints = kwargs["input_data"]["recovery_hints"]
        assert hints["compiler_status"] == "failed"
        assert "undeclared identifier 'result'" in "\n".join(hints["compiler_diagnostics"])
        assert hints["combined_blocking_findings"]
        source.write_text("int servicecgi_main(void) { int result = 1; return result; }\n", encoding="utf-8")
        return False, {"error": "invalid repair JSON"}, "edited source but emitted invalid JSON"

    monkeypatch.setattr(pipeline_runner, "_run_agent4_llm_validation", pass_validation)
    monkeypatch.setattr(pipeline_runner, "_run_agent4_compile_check", fake_compile_check)
    monkeypatch.setattr(pipeline_runner, "call_claude_agent", fake_repair_call)
    monkeypatch.setattr(pipeline_runner, "_agent4_repair_config", lambda: (2, 30))

    success, repaired, _ = pipeline_runner._run_agent4_reconstruction_repair_loop(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        task_prompt="repair",
        input_data=input_data,
        pipeline_state={"output_dir": str(tmp_path)},
        agent_dir=tmp_path / "agent4",
        initial_success=True,
        initial_output=output,
        initial_raw="initial",
        verbose=False,
    )

    assert success is True
    assert len(validation_calls) == 2
    assert len(repair_calls) == 1
    assert repaired["agent4_compile_check"]["status"] == "pass"
    assert repaired["agent4_combined_validation"]["status"] == "pass"
    assert repaired["reconstruction_repair"]["status"] == "repaired"


def test_agent4_repair_config_supports_environment_override(monkeypatch):
    monkeypatch.setenv("PIPELINE_AGENT4_MAX_REPAIR_ATTEMPTS", "4")
    monkeypatch.setenv("PIPELINE_AGENT4_REPAIR_TIMEOUT_SECONDS", "75")

    assert pipeline_runner._agent4_repair_config() == (4, 75)


def test_agent4_validation_input_records_source_read_errors(tmp_path):
    input_data = {
        "selected_contract": {"contract_id": "c1"},
        "decompile_files": [],
    }
    output = {
        "status": "success",
        "source_files": ["missing.c"],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
    }

    validation_input = pipeline_runner._build_agent4_validation_input(
        input_data,
        {"output_dir": str(tmp_path)},
        output,
    )

    assert validation_input["generated_sources"] == []
    assert validation_input["source_read_errors"][0]["path"] == "missing.c"
    assert validation_input["source_read_errors"][0]["error"] == "source file was not resolved"


def test_agent4_global_storage_shape_evidence_flags_pointer_sentinel_risk(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text(
        """
        struct http_param { struct http_param *next; struct http_param *prev; char *name; void *value; };
        void *off_433120 = (void *)&off_433120;
        int servicecgi_main(void) {
          struct http_param *v13;
          struct http_param *v10;
          struct http_param *v11;
          v13 = (struct http_param *)off_433120;
          if ((struct http_param *)off_433120 == (struct http_param *)&off_433120)
            return 0;
          v10 = (struct http_param *)*((struct http_param **)off_433120 + 1);
          v11 = *(struct http_param **)off_433120;
          v10->next = v11;
          v11->prev = v10;
          v13->next = 0;
          v13->prev = 0;
          return 0;
        }
        """,
        encoding="utf-8",
    )

    evidence = pipeline_runner._collect_agent4_global_storage_shape_evidence(
        [{"path": str(source), "text": source.read_text(encoding="utf-8")}]
    )

    assert evidence["risks"]
    assert evidence["risks"][0]["kind"] == "pointer_global_self_address_struct_sentinel_risk"
    assert evidence["risks"][0]["global"] == "off_433120"


def test_agent4_global_storage_shape_evidence_allows_real_struct_backing_storage(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text(
        """
        struct http_param { struct http_param *next; struct http_param *prev; char *name; void *value; };
        static struct http_param off_433120;
        int servicecgi_main(void) {
          struct http_param *s = &off_433120;
          s->next = s;
          s->prev = s;
          return 0;
        }
        """,
        encoding="utf-8",
    )

    evidence = pipeline_runner._collect_agent4_global_storage_shape_evidence(
        [{"path": str(source), "text": source.read_text(encoding="utf-8")}]
    )

    assert evidence["risks"] == []


def test_agent4_validator_pass_is_rejected_when_global_storage_shape_risk_remains(tmp_path, monkeypatch):
    source = tmp_path / "servicecgi_main.c"
    source.write_text(
        """
        struct http_param { struct http_param *next; struct http_param *prev; char *name; void *value; };
        struct http_param *off_433120 = (struct http_param *)&off_433120;
        int servicecgi_main(void) {
          struct http_param *v10;
          struct http_param *v11;
          if (off_433120 == (struct http_param *)&off_433120)
            return 0;
          v10 = off_433120->next;
          v11 = off_433120->prev;
          v10->prev = v11;
          v11->next = v10;
          return 0;
        }
        """,
        encoding="utf-8",
    )

    monkeypatch.setattr(
        pipeline_runner,
        "call_claude_agent",
        lambda **kwargs: (
            True,
            {
                "status": "pass",
                "summary": "incorrectly approved",
                "rule_results": [{"rule": "parity", "status": "pass", "findings": []}],
                "violations": [],
                "repair_hints": [],
                "semantic_equivalence_notes": [],
                "source_to_sink_complete": True,
                "campaign_eligible": True,
                "semantic_gap": False,
                "semantic_gap_kind": "none",
                "critical_semantic_stubs": [],
                "fidelity": "real_no_stubs",
            },
            "{}",
        ),
    )

    validation = pipeline_runner._run_agent4_llm_validation(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        input_data={"selected_contract": {"contract_id": "c1"}, "decompile_files": []},
        pipeline_state={"output_dir": str(tmp_path)},
        output={"status": "success", "source_files": [str(source)]},
        validation_dir=tmp_path / "agent4_validation_00",
        validation_index=0,
        timeout_seconds=30,
        verbose=False,
    )

    assert validation["status"] == "fail"
    assert validation["campaign_eligible"] is False
    assert validation["semantic_gap"] is True
    assert any(v.startswith("global_storage_shape_unresolved") for v in validation["violations"])


def test_agent4_generated_vararg_parity_evidence_flags_under_supplied_format(tmp_path):
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        """
        #include <stdarg.h>
        #include <stdio.h>
        int lxmldbc_system(char *format, ...) {
          char s[1024];
          va_list ap;
          va_start(ap, format);
          vsnprintf(s, sizeof(s), format, ap);
          return 0;
        }
        int ssdpcgi_main(void) {
          char *v6;
          char *a, *b, *c, *d;
          v6 = "%s uuid %s:%s %s %s &";
          lxmldbc_system(v6, a, b, c, d);
          return 0;
        }
        """,
        encoding="utf-8",
    )

    evidence = pipeline_runner._collect_agent4_generated_vararg_parity_evidence(
        [{"path": str(source), "text": source.read_text(encoding="utf-8")}]
    )

    assert evidence["risks"]
    risk = evidence["risks"][0]
    assert risk["kind"] == "generated_vararg_placeholder_under_supplied"
    assert risk["callee"] == "lxmldbc_system"
    assert risk["visible_vararg_count"] == 4
    assert risk["max_format_placeholder_count"] == 5


def test_agent4_validator_pass_is_rejected_when_generated_vararg_under_supplied(tmp_path, monkeypatch):
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        """
        #include <stdarg.h>
        #include <stdio.h>
        int lxmldbc_system(char *format, ...) {
          char s[1024];
          va_list ap;
          va_start(ap, format);
          vsnprintf(s, sizeof(s), format, ap);
          return 0;
        }
        int ssdpcgi_main(void) {
          char *v6;
          char *a, *b, *c, *d;
          v6 = "%s uuid %s:%s %s %s &";
          lxmldbc_system(v6, a, b, c, d);
          return 0;
        }
        """,
        encoding="utf-8",
    )
    monkeypatch.setattr(
        pipeline_runner,
        "call_claude_agent",
        lambda **kwargs: (
            True,
            {
                "status": "pass",
                "summary": "incorrectly approved non-blocking vararg gap",
                "rule_results": [{"rule": "argument_count", "status": "pass", "findings": []}],
                "violations": [],
                "repair_hints": [],
                "semantic_equivalence_notes": [],
                "source_to_sink_complete": True,
                "campaign_eligible": True,
                "semantic_gap": False,
                "semantic_gap_kind": "none",
                "critical_semantic_stubs": [],
                "fidelity": "real_with_campaign_warnings",
            },
            "{}",
        ),
    )

    validation = pipeline_runner._run_agent4_llm_validation(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        input_data={"selected_contract": {"contract_id": "c1"}, "decompile_files": []},
        pipeline_state={"output_dir": str(tmp_path)},
        output={"status": "success", "source_files": [str(source)]},
        validation_dir=tmp_path / "agent4_validation_00",
        validation_index=0,
        timeout_seconds=30,
        verbose=False,
    )

    assert validation["status"] == "fail"
    assert validation["campaign_eligible"] is False
    assert validation["semantic_gap"] is True
    assert any(v.startswith("generated_vararg_parity_unresolved") for v in validation["violations"])


def test_agent4_llm_validation_invalid_output_fails_closed(tmp_path, monkeypatch):
    source = tmp_path / "cgibin_main.c"
    source.write_text("int cgibin_main(void) { return 0; }\n", encoding="utf-8")
    input_data = {
        "selected_contract": {"contract_id": "c1"},
        "decompile_files": [],
    }
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
    }

    monkeypatch.setattr(
        pipeline_runner,
        "call_claude_agent",
        lambda **kwargs: (False, {"error": "invalid validator JSON"}, "not json"),
    )

    validation = pipeline_runner._run_agent4_llm_validation(
        config=pipeline_runner.load_agent_config("agent4_decompiler"),
        input_data=input_data,
        pipeline_state={"output_dir": str(tmp_path)},
        output=output,
        validation_dir=tmp_path / "agent4_validation_00",
        validation_index=0,
        timeout_seconds=30,
        verbose=False,
    )

    assert validation["status"] == "fail"
    assert validation["violations"] == ["llm_validator_failed"]
    assert (tmp_path / "agent4_validation_00" / "validation_input.json").exists()
    assert (tmp_path / "agent4_validation_00" / "validation_output.json").exists()


def test_agent4_call_claude_recovers_fenced_json_and_normalizes_completed_status(tmp_path, monkeypatch):
    source = tmp_path / "servicecgi_main.c"
    source.write_text("int servicecgi_main(void) { return 0; }\n", encoding="utf-8")
    raw = """
Explanation that should not have been emitted.

```json
{
  "status": "completed",
  "source_files": ["servicecgi_main.c"],
  "fidelity": "real_no_stubs",
  "semantic_gap": false,
  "campaign_eligible": true,
  "source_to_sink_complete": true
}
```
"""

    def fake_run(cmd, **kwargs):
        assert "AGENT4 JSON-ONLY OUTPUT RULE" in kwargs["input"]
        return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")

    monkeypatch.setattr(pipeline_runner.subprocess, "run", fake_run)

    success, output, _ = pipeline_runner.call_claude_agent(
        agent_config=pipeline_runner.load_agent_config("agent4_decompiler"),
        task_prompt="reconstruct",
        input_data={"output_dir": str(tmp_path), "selected_contract": {}, "decompile_files": []},
        phase_dir=tmp_path,
        timeout_seconds=30,
        verbose=False,
    )

    assert success is True
    assert output["status"] == "success"
    assert output["source_files"] == ["servicecgi_main.c"]
    assert output["raw_output_json_recovered"] is True
    assert output["raw_output_had_non_json_text"] is True
    assert output["json_recovery_method"] == "markdown_fenced_json"
    assert output["raw_output_schema_invalid"] is True
    assert any("invalid value 'completed'" in item for item in output["schema_validation_errors"])
    assert "campaign_eligible" not in output
    assert output["agent4_self_report_ignored"]["campaign_eligible"] is True
    assert output["agent4_self_report_ignored"]["source_to_sink_complete"] is True


def test_agent4_json_extractor_selects_last_required_key_candidate():
    raw = """
{"status": "debug"}
later:
{"status":"completed","source_files":["a.c"],"entry_function":"main","selected_contract_id":"c1","fidelity":"real_no_stubs","semantic_gap":false,"campaign_eligible":true,"source_to_sink_complete":true}
"""

    parsed, meta = pipeline_runner.extract_json_from_text_with_metadata(
        raw,
        required_keys=[
            "status",
            "source_files",
            "entry_function",
            "selected_contract_id",
        ],
    )

    assert parsed["source_files"] == ["a.c"]
    assert meta["selected_has_all_required_keys"] is True
    assert meta["json_recovery_method"] == "brace_balanced_scan"


def test_agent5_json_extractor_prefers_top_level_harness_metadata(tmp_path, monkeypatch):
    raw = """
Generated the harness.

```json
{
  "status": "success",
  "fuzzer_driver": "/tmp/target_fuzzer.c",
  "env_shim_report": "/tmp/env_shim_report.json",
  "hook_rewrite_report": "/tmp/hook_rewrite_report.json",
  "harness_seed_abi": {
    "version": 1,
    "layout_kind": "env_block_then_stdin",
    "status": "success"
  }
}
```
"""

    def fake_run(cmd, **kwargs):
        assert "AGENT5 JSON-ONLY OUTPUT RULE" in kwargs["input"]
        return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")

    monkeypatch.setattr(pipeline_runner.subprocess, "run", fake_run)

    success, output, _ = pipeline_runner.call_claude_agent(
        agent_config=pipeline_runner.load_agent_config("agent5_fuzzer_generator"),
        task_prompt="generate",
        input_data={
            "source_files": [str(tmp_path / "target.c")],
            "entry_function": "target",
            "output_dir": str(tmp_path),
        },
        phase_dir=tmp_path,
        timeout_seconds=30,
        verbose=False,
    )

    assert success is True
    assert output["status"] == "success"
    assert output["fuzzer_driver"] == "/tmp/target_fuzzer.c"
    assert output["harness_seed_abi"]["layout_kind"] == "env_block_then_stdin"
    meta = output["raw_output_parse_status"]
    assert meta["selected_preferred_key_count"] >= 4
    assert meta["json_recovery_method"] == "markdown_fenced_json"


def test_agent5_finalize_resolves_relative_fuzzer_driver_against_output_dir(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text("int LLVMFuzzerTestOneInput(const unsigned char *Data, unsigned long Size){(void)Data;(void)Size;return 0;}\n", encoding="utf-8")
    agent_dir = tmp_path / "phase_05" / "agent5_fuzzer_generator"
    agent_dir.mkdir(parents=True)

    output = pipeline_runner.finalize_agent_output_record(
        "agent5_fuzzer_generator",
        {"status": "success", "fuzzer_driver": "target_fuzzer.c"},
        {"output_dir": str(tmp_path), "firmware_state_model": {}},
        agent_dir,
    )

    assert output["fuzzer_driver"] == str(driver.resolve())


def test_agent4_artifact_recovery_without_json_uses_output_dir_sources(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    header = tmp_path / "servicecgi_main.h"
    source.write_text("int servicecgi_main(void) { return 0; }\n", encoding="utf-8")
    header.write_text("#pragma once\n", encoding="utf-8")

    recovered = pipeline_runner.recover_agent_output_from_artifacts(
        "agent4_decompiler",
        "I wrote servicecgi_main.c and servicecgi_main.h but forgot JSON.",
        {"output_dir": str(tmp_path)},
        tmp_path / "phase_03",
        parsed_output=None,
        schema_validation_errors=["Failed to extract JSON"],
        raw_output_parse_status={"json_recovery_method": "none"},
    )

    assert recovered["status"] == "success"
    assert str(source.resolve()) in recovered["source_files"]
    assert str(header.resolve()) in recovered["source_files"]
    assert recovered["recovered_from_artifact"] is True
    assert "campaign_eligible" not in recovered
    assert "source_to_sink_complete" not in recovered


def test_non_agent4_schema_failure_remains_strict(tmp_path, monkeypatch):
    raw = '{"status":"completed"}'
    config = {
        "agent_id": "dummy_agent",
        "name": "DummyAgent",
        "system_prompt": "",
        "input_schema": {"type": "object"},
        "output_schema": {
            "type": "object",
            "required": ["status"],
            "properties": {"status": {"type": "string", "enum": ["success"]}},
        },
    }

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")

    monkeypatch.setattr(pipeline_runner.subprocess, "run", fake_run)

    success, output, _ = pipeline_runner.call_claude_agent(
        agent_config=config,
        task_prompt="run",
        input_data={},
        phase_dir=tmp_path,
        timeout_seconds=30,
        verbose=False,
    )

    assert success is False
    assert output["error"] == "Output validation failed"
    assert "invalid value 'completed'" in output["validation_errors"][0]


def test_reconstruction_gate_fails_on_evaluator_warn(tmp_path):
    original = tmp_path / "40C670.c"
    original.write_text(
        """
        int cgibin_main(void) {
          return system("/etc/scripts/dbsave.sh");
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "cgibin_main.c"
    source.write_text("int cgibin_main(void) { return 0; }\n", encoding="utf-8")
    state = {"semantic_contracts": [build_semantic_contract(_slice())]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_source_refs": [{"function": "cgibin_main", "path": str(original)}],
        "slice_groups": [{"entry": "cgibin_main", "sink": "system", "path": ["cgibin_main", "system"]}],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="warn")

    result = run_reconstruction_gate(state, output)

    assert result["status"] == "fail"
    assert output["reconstruction_fidelity"]["status"] == "fail"
    assert "Agent4 evaluator returned status 'warn'" in output["reconstruction_fidelity"]["violations"][0]
    assert output["reconstruction_fidelity"]["llm_validator"] is True


def test_reconstruction_gate_fails_when_compiler_check_fails(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text("int servicecgi_main(void) { result = 1; return result; }\n", encoding="utf-8")
    output = {
        "status": "success",
        "source_files": [str(source)],
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="pass")
    output["agent4_compile_check"] = {
        "status": "failed",
        "warnings": ["servicecgi_main.c:1:29: error: use of undeclared identifier 'result'"],
        "stderr_tail": "error: use of undeclared identifier 'result'",
    }
    output["agent4_combined_validation"] = {
        "status": "fail",
        "evaluator_status": "pass",
        "compiler_status": "failed",
        "blocking_findings": [
            {
                "code": "agent4_compile_check_not_pass",
                "message": "Agent4 compiler syntax check returned status 'failed'.",
            }
        ],
        "diagnostic_findings": [],
        "repair_hints": ["Fix all compiler syntax errors reported by clang before changing Agent4 metadata."],
        "evaluator_violations": [],
        "evaluator_rule_results": [],
        "compiler_command": ["clang", "-fsyntax-only", str(source)],
        "compiler_diagnostics": ["servicecgi_main.c:1:29: error: use of undeclared identifier 'result'"],
        "compiler_stderr_tail": "error: use of undeclared identifier 'result'",
    }

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert output["semantic_gap"] is True
    assert "Agent4 compiler syntax check returned status 'failed'." in output["reconstruction_fidelity"]["violations"]


def test_reconstruction_gate_fails_evaluator_pass_with_inconsistent_fields(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text("int servicecgi_main(void) { return 0; }\n", encoding="utf-8")
    output = {
        "status": "success",
        "source_files": [str(source)],
        "entry_function": "servicecgi_main",
        "selected_contract_id": "c1",
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
    }
    _attach_llm_validation(
        output,
        status="pass",
        source_to_sink_complete=False,
        campaign_eligible=True,
        semantic_gap=False,
        fidelity="real_with_campaign_warnings",
    )

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert any("status_pass_requires_source_to_sink_complete_true" in item for item in output["reconstruction_fidelity"]["violations"])


def test_reconstruction_gate_fails_evaluator_pass_with_critical_stub(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text("int servicecgi_main(void) { return 0; }\n", encoding="utf-8")
    output = {
        "status": "success",
        "source_files": [str(source)],
        "entry_function": "servicecgi_main",
        "selected_contract_id": "c1",
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(
        output,
        status="pass",
        source_to_sink_complete=True,
        campaign_eligible=True,
        semantic_gap=True,
        semantic_gap_kind="campaign_blocking_semantic_gap",
        critical_semantic_stubs=["sess_ispoweruser: auth gate stubbed to return 1"],
        fidelity="real_with_dependency_stubs",
    )

    result = run_reconstruction_gate({"semantic_contracts": []}, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert "sess_ispoweruser" in " ".join(result["reasons"])
    assert any("status_pass_requires_no_critical_semantic_stubs" in item for item in output["reconstruction_fidelity"]["violations"])


def test_state_modeler_extracts_environment_files_and_sink_policy(tmp_path):
    source = tmp_path / "cgibin_main.c"
    source.write_text(
        """
        #include <stdlib.h>
        int cgibin_main(void) {
          char *q = getenv("QUERY_STRING");
          FILE *fp = fopen("/var/etc/hnapasswd", "r");
          return system(q);
        }
        """,
        encoding="utf-8",
    )
    contract = build_semantic_contract(
        _slice(),
        {"cgibin_main": {"name": "cgibin_main", "receiver": "http", "reason": "CGI request handler"}},
        {"system": {"name": "system", "category": "execution", "danger_level": "critical"}},
    )
    ok, output, _ = run_agent45_state_modeler(
        {
            "source_files": [str(source)],
            "entry_function": "cgibin_main",
            "output_dir": str(tmp_path / "out"),
            "selected_contract": contract,
            "semantic_contracts": [contract],
        },
        tmp_path / "phase_04",
    )

    assert ok is True
    model = json.loads(Path(output["firmware_state_model_path"]).read_text())
    assert any(v["name"] == "QUERY_STRING" for v in model["environment_variables"])
    passwd_fixture = next(f for f in model["filesystem_fixtures"] if f["firmware_path"] == "/var/etc/hnapasswd")
    assert passwd_fixture["state_class"] == "mutable_fixture"
    assert passwd_fixture["sandbox_root"] == "rw"
    assert passwd_fixture["fuzzable"] is False
    assert passwd_fixture["fuzz_source"] is False
    assert passwd_fixture["fuzz_source_reason"] == "state_fixture_only_no_runtime_override_evidence"
    assert not any(
        channel.get("kind") == "file" and channel.get("path") == "/var/etc/hnapasswd"
        for channel in model["input_channels"]
    )
    assert model["filesystem_sandbox_policy"]["enabled"] is True
    assert model["filesystem_sandbox_policy"]["method"] == "worker_rw_with_shared_ro_fallback"
    assert model["sink_observation"][0]["sink"] == "system"
    assert model["vulnerability_model"]["primary_class"] == "command_injection"
    assert "sink_argument_contains_fuzz_bytes" in model["vulnerability_model"]["evidence_requirements"]
    assert model["sink_observation"][0]["vulnerability_class"] == "command_injection"
    assert model["sink_observation"][0]["side_effect_policy"] == "block_host_execution"


def test_state_modeler_only_marks_file_fuzz_source_with_runtime_override_evidence(tmp_path):
    source = tmp_path / "handler.c"
    source.write_text(
        """
        #include <stdio.h>
        int handler(void) {
          FILE *fp = fopen("/tmp/request_override", "r");
          return fp ? 0 : -1;
        }
        """,
        encoding="utf-8",
    )
    contract = build_semantic_contract(_slice())
    contract["state_dependencies"] = [
        {
            "path": "/tmp/request_override",
            "kind": "runtime_file_override",
            "description": "testcase bytes write file before invoking target",
        }
    ]

    ok, output, _ = run_agent45_state_modeler(
        {
            "source_files": [str(source)],
            "entry_function": "handler",
            "output_dir": str(tmp_path / "out"),
            "selected_contract": contract,
            "semantic_contracts": [contract],
        },
        tmp_path / "phase_04",
    )

    assert ok is True
    model = json.loads(Path(output["firmware_state_model_path"]).read_text())
    fixture = next(f for f in model["filesystem_fixtures"] if f["firmware_path"] == "/tmp/request_override")
    assert fixture["fuzzable"] is True
    assert fixture["fuzz_source"] is True
    assert fixture["fuzz_source_requires_runtime_override"] is True
    assert fixture["fuzz_source_reason"] == "runtime_override_evidence"
    channel = next(
        c
        for c in model["input_channels"]
        if c.get("kind") == "file" and c.get("path") == "/tmp/request_override"
    )
    assert channel["fuzz_source"] is True
    assert channel["requires_runtime_override_evidence"] is True


def test_state_modeler_keeps_session_fixture_state_only_without_runtime_override(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text(
        """
        #include <stdio.h>
        int servicecgi_main(void) {
          FILE *fp = fopen("/var/session/<id>", "r");
          return system("service foo restart");
        }
        """,
        encoding="utf-8",
    )
    contract = build_semantic_contract(
        _slice(),
        {"servicecgi_main": {"name": "servicecgi_main", "receiver": "http", "reason": "CGI request handler"}},
        {"system": {"name": "system", "category": "execution", "danger_level": "critical"}},
    )

    ok, output, _ = run_agent45_state_modeler(
        {
            "source_files": [str(source)],
            "entry_function": "servicecgi_main",
            "output_dir": str(tmp_path / "out"),
            "selected_contract": contract,
            "semantic_contracts": [contract],
        },
        tmp_path / "phase_04",
    )

    assert ok is True
    model = json.loads(Path(output["firmware_state_model_path"]).read_text())
    fixture = next(f for f in model["filesystem_fixtures"] if f["firmware_path"] == "/var/session/<id>")
    assert fixture["role"] == "authentication_state"
    assert fixture["state_class"] == "mutable_fixture"
    assert fixture["sandbox_root"] == "rw"
    assert fixture["fuzzable"] is False
    assert fixture["fuzz_source"] is False
    assert fixture["fuzz_source_reason"] == "state_fixture_only_no_runtime_override_evidence"
    assert not any(channel.get("kind") == "file" for channel in model["input_channels"])
    assert run_state_model_gate(output, {"semantic_contracts": [contract]})["status"] == "pass"


def test_state_model_gate_requires_model_for_http_execution_contract():
    contract = build_semantic_contract(
        _slice(),
        {"cgibin_main": {"name": "cgibin_main", "receiver": "http", "reason": "CGI request handler"}},
        {"system": {"name": "system", "category": "execution", "danger_level": "critical"}},
    )
    output = {
        "status": "success",
        "selected_contract": contract,
        "firmware_state_model": {
            "contract_id": contract["contract_id"],
            "entry": "cgibin_main",
            "sink": "system",
            "environment_variables": [{"name": "QUERY_STRING", "default": "", "required": True}],
            "filesystem_fixtures": [],
            "path_remaps": [],
            "input_channels": [{"kind": "envp", "semantic_role": "http_like_environment", "fuzz_source": True}],
            "sink_observation": [{"sink": "system", "policy": "intercept_and_record"}],
            "reset_policy": {"reset_before_each_testcase": True},
        },
    }

    result = run_state_model_gate(output, {"semantic_contracts": [contract]})

    assert result["status"] == "pass"
    assert result["evidence"]["environment_variable_count"] == 1


def test_state_modeler_adds_file_and_network_vulnerability_observations(tmp_path):
    source = tmp_path / "handler.c"
    source.write_text(
        """
        int handler(char *p) {
          FILE *fp = fopen("/etc/config/app", "r");
          return connect(3, 0, 0);
        }
        """,
        encoding="utf-8",
    )
    file_contract = build_semantic_contract(
        {
            "entry": "handler",
            "sink": "fopen",
            "path": ["handler", "fopen"],
            "call_edges": [{"caller": "handler", "callee": "fopen"}],
        },
        {"handler": {"name": "handler", "receiver": "http", "reason": "CGI handler"}},
        {
            "fopen": {
                "name": "fopen",
                "category": "file_access",
                "danger_level": "high",
                "vulnerability_classes": ["path_traversal"],
                "observation_policy": "filesystem_path_hook",
                "evidence_requirements": ["file_sink_invoked"],
                "harness_guidance": ["hook_file_api", "use_worker_rw_shared_ro_sandbox"],
            }
        },
    )
    network_contract = build_semantic_contract(
        {
            "entry": "handler",
            "sink": "connect",
            "path": ["handler", "connect"],
            "call_edges": [{"caller": "handler", "callee": "connect"}],
        },
        {"handler": {"name": "handler", "receiver": "http", "reason": "CGI handler"}},
        {
            "connect": {
                "name": "connect",
                "category": "network",
                "danger_level": "high",
                "vulnerability_classes": ["ssrf_network_side_effect"],
                "observation_policy": "network_destination_hook",
                "evidence_requirements": ["network_sink_invoked"],
                "harness_guidance": ["hook_network_api", "block_real_external_network"],
            }
        },
    )

    ok_file, file_output, _ = run_agent45_state_modeler(
        {
            "source_files": [str(source)],
            "entry_function": "handler",
            "output_dir": str(tmp_path / "file_out"),
            "selected_contract": file_contract,
            "semantic_contracts": [file_contract],
        },
        tmp_path / "phase_file",
    )
    ok_network, network_output, _ = run_agent45_state_modeler(
        {
            "source_files": [str(source)],
            "entry_function": "handler",
            "output_dir": str(tmp_path / "net_out"),
            "selected_contract": network_contract,
            "semantic_contracts": [network_contract],
        },
        tmp_path / "phase_net",
    )

    assert ok_file is True
    file_model = json.loads(Path(file_output["firmware_state_model_path"]).read_text())
    assert file_model["vulnerability_model"]["primary_class"] == "path_traversal"
    assert file_model["sink_observation"][0]["side_effect_policy"] == "redirect_to_worker_filesystem_sandbox"
    assert file_model["filesystem_sandbox_policy"]["enabled"] is True
    assert ok_network is True
    network_model = json.loads(Path(network_output["firmware_state_model_path"]).read_text())
    assert network_model["vulnerability_model"]["primary_class"] == "ssrf_network_side_effect"
    assert network_model["sink_observation"][0]["side_effect_policy"] == "block_real_external_network"


def test_state_model_gate_requires_filesystem_sandbox_policy():
    output = {
        "status": "success",
        "firmware_state_model": {
            "contract_id": "c1",
            "environment_variables": [],
            "filesystem_fixtures": [{"firmware_path": "/etc/config/app"}],
            "path_remaps": [{"firmware_prefix": "/etc/config"}],
            "input_channels": [{"kind": "file", "fuzz_source": True}],
            "sink_observation": [],
            "reset_policy": {"reset_before_each_testcase": True},
        },
    }

    result = run_state_model_gate(output, {"semantic_contracts": []})

    assert result["status"] == "warn"
    assert "filesystem_sandbox_policy" in " ".join(result["reasons"])


def test_harness_gate_warns_on_shared_writable_filesystem_fixture(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        #define FS_BASE "fs"
        FILE *fopen(const char *pathname, const char *mode) {
          return real_fopen(remap_path(pathname), mode);
        }
        """,
        encoding="utf-8",
    )
    state = {
        "firmware_state_model": {
            "filesystem_fixtures": [{"firmware_path": "/var/etc/passwd"}],
            "path_remaps": [{"firmware_prefix": "/var/etc", "host_prefix": "fs/var/etc"}],
        },
        "semantic_contracts": [],
    }
    output = {"status": "success", "fuzzer_driver": str(driver)}

    result = run_harness_gate(output, state)

    assert result["status"] == "warn"
    assert "worker-specific writable" in " ".join(result["reasons"])
    assert result["evidence"]["filesystem_sandbox"]["inspected_harness_source"] is True


def test_harness_gate_accepts_worker_rw_and_shared_ro_fixture_model(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        #define FS_DEFAULT_RW_ROOT "fs_workers"
        #define FS_DEFAULT_RO_BASE "fs_ro"
        static int fs_mode_is_write(const char *mode) { return strchr(mode, 'w') != 0; }
        static void init_fs_bases(void) {
          getenv("FIRMFUZZ_FS_RW_BASE");
          getenv("FIRMFUZZ_FS_RO_BASE");
          getenv("FIRMFUZZ_WORKER_ID");
          getpid();
        }
        """,
        encoding="utf-8",
    )
    state = {
        "firmware_state_model": {
            "filesystem_fixtures": [{"firmware_path": "/etc/templates/default.php"}],
            "path_remaps": [{"firmware_prefix": "/etc/templates", "host_prefix": "fs_ro/etc/templates"}],
        },
        "semantic_contracts": [],
    }
    output = {"status": "success", "fuzzer_driver": str(driver)}

    result = run_harness_gate(output, state)

    assert result["status"] == "pass"
    assert result["evidence"]["filesystem_sandbox"]["has_worker_writable_root"] is True
    assert result["evidence"]["filesystem_sandbox"]["has_shared_readonly_root"] is True
    assert result["evidence"]["filesystem_sandbox"]["has_mode_sensitive_file_remap"] is True


def test_harness_gate_fails_when_vulnerability_observation_hook_is_missing(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          return 0;
        }
        """,
        encoding="utf-8",
    )
    state = {
        "firmware_state_model": {
            "vulnerability_model": {"primary_class": "command_injection", "classes": ["command_injection"]},
            "sink_observation": [{"sink": "system", "vulnerability_class": "command_injection"}],
        },
        "semantic_contracts": [],
    }
    output = {"status": "success", "fuzzer_driver": str(driver)}

    result = run_harness_gate(output, state)

    assert result["status"] == "fail"
    assert "FIRMFUZZ_SINK_REPORT" in " ".join(result["reasons"])
    assert "command_injection" in result["evidence"]["vulnerability_hooks"]["missing_hooks"]


def test_harness_gate_accepts_command_observation_hook(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        void firmfuzz_set_current_input(const unsigned char *Data, size_t Size);
        static FILE *sink_report;
        void init_report(void) { getenv("FIRMFUZZ_SINK_REPORT"); }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          firmfuzz_set_current_input(Data, Size);
          return 0;
        }
        int sink_hook_system(const char *cmd) { fprintf(sink_report, "%s", cmd); return 0; }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "target.c"
    source.write_text(
        """
        int lxmldbc_system(const char *s) {
          return sink_hook_system(s);
        }
        """,
        encoding="utf-8",
    )
    report = tmp_path / "hook_rewrite_report.json"
    report.write_text(
        json.dumps(
                {
                    "status": "success",
                    "rewritten_call_count": 1,
                    "validated_hooked_call_count": 1,
                    "driver_current_input_injected": True,
                    "rewritten_sink_calls": [
                        {"file": str(source), "line": 3, "original_sink": "system", "hook": "sink_hook_system"}
                    ],
            }
        ),
        encoding="utf-8",
    )
    state = {
        "firmware_state_model": {
            "vulnerability_model": {"primary_class": "command_injection", "classes": ["command_injection"]},
            "sink_observation": [{"sink": "system", "vulnerability_class": "command_injection"}],
        },
        "semantic_contracts": [],
    }
    output = {
        "status": "success",
        "fuzzer_driver": str(driver),
        "source_files": [str(source)],
        "hook_rewrite_report": str(report),
    }

    result = run_harness_gate(output, state)

    assert result["status"] == "pass"
    assert result["evidence"]["vulnerability_hooks"]["has_sink_report"] is True
    assert result["evidence"]["vulnerability_hooks"]["missing_hooks"] == []
    assert result["evidence"]["vulnerability_hooks"]["direct_sink_calls_remaining"] == []


def test_hook_enforcement_rewrites_wrapper_system_call(tmp_path):
    driver = tmp_path / "driver.c"
    driver.write_text(
        """
        #include <stddef.h>
        int lxmldbc_system(const char *);
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          return lxmldbc_system((const char *)Data);
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        """
        int lxmldbc_system(const char *format) {
          char s[128];
          /* system(\"comment\") must not be rewritten */
          const char *literal = "system(literal)";
          return system(s);
        }
        """,
        encoding="utf-8",
    )
    input_data = {
        "source_files": [str(source)],
        "output_dir": str(tmp_path),
        "selected_contract": {
            "contract_id": "contract_bc54caf29d81",
            "sink": {"name": "lxmldbc_system", "vulnerability_classes": ["command_injection"]},
            "call_path": ["ssdpcgi_main", "lxmldbc_system", "system"],
        },
        "firmware_state_model": {
            "contract_id": "contract_bc54caf29d81",
            "vulnerability_model": {"classes": ["command_injection"], "primary_class": "command_injection"},
            "sink_observation": [{"sink": "lxmldbc_system", "vulnerability_class": "command_injection"}],
        },
    }

    output = pipeline_runner.enforce_sink_hooks_on_sources(
        {"status": "success", "fuzzer_driver": str(driver)},
        input_data,
        tmp_path / "phase_05" / "agent5_fuzzer_generator",
    )

    rewritten = source.read_text(encoding="utf-8")
    report = json.loads(Path(output["hook_rewrite_report"]).read_text())
    assert output["hook_enforcement_status"] == "success"
    assert "return sink_hook_system(s);" in rewritten
    assert 'system(literal)' in rewritten
    assert 'system("comment")' in rewritten
    assert report["rewritten_call_count"] == 1
    assert report["rewritten_sink_calls"][0]["original_sink"] == "system"
    assert Path(output["hook_runtime_sources"][0]).exists()


def test_harness_gate_fails_when_direct_system_call_remains_after_hook_definition(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        void init_report(void) { getenv("FIRMFUZZ_SINK_REPORT"); }
        int sink_hook_system(const char *cmd) { return 0; }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "target.c"
    source.write_text(
        """
        int lxmldbc_system(const char *s) {
          return system(s);
        }
        """,
        encoding="utf-8",
    )
    report = tmp_path / "hook_rewrite_report.json"
    report.write_text(json.dumps({"status": "failed_no_rewrites", "rewritten_call_count": 0}), encoding="utf-8")
    state = {
        "firmware_state_model": {
            "vulnerability_model": {"primary_class": "command_injection", "classes": ["command_injection"]},
            "sink_observation": [{"sink": "system", "vulnerability_class": "command_injection"}],
        },
        "semantic_contracts": [],
    }

    result = run_harness_gate(
        {
            "status": "success",
            "fuzzer_driver": str(driver),
            "source_files": [str(source)],
            "hook_rewrite_report": str(report),
        },
        state,
    )

    assert result["status"] == "fail"
    direct = result["evidence"]["vulnerability_hooks"]["direct_sink_calls_remaining"]
    assert direct and direct[0]["sink"] == "system"


def test_hook_enforcement_rewrites_multiple_vulnerability_class_sinks(tmp_path):
    driver = tmp_path / "driver.c"
    driver.write_text(
        """
        #include <stddef.h>
        void target(char *);
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          target((char *)Data);
          return 0;
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "multi_sink.c"
    source.write_text(
        """
        void target(char *p) {
          popen(p, "r");
          execve(p, 0, 0);
          connect(3, 0, 0);
          fopen(p, "r");
          unlink(p);
          nvram_set("k", p);
          syslog(3, p);
        }
        """,
        encoding="utf-8",
    )
    input_data = {
        "source_files": [str(source)],
        "output_dir": str(tmp_path),
        "selected_contract": {"contract_id": "contract_multi", "sink": {"name": "popen"}},
        "firmware_state_model": {
            "contract_id": "contract_multi",
            "vulnerability_model": {
                "classes": [
                    "command_injection",
                    "ssrf_network_side_effect",
                    "path_traversal",
                    "config_tampering",
                    "format_string",
                ]
            },
            "sink_observation": [],
        },
    }

    output = pipeline_runner.enforce_sink_hooks_on_sources(
        {"status": "success", "fuzzer_driver": str(driver)},
        input_data,
        tmp_path / "phase_05" / "agent5_fuzzer_generator",
    )

    rewritten = source.read_text(encoding="utf-8")
    assert output["hook_enforcement_status"] == "success"
    for expected in (
        "sink_hook_popen(",
        "sink_hook_execve(",
        "sink_hook_connect(",
        "sink_hook_fopen(",
        "sink_hook_unlink(",
        "sink_hook_nvram_set(",
        "sink_hook_syslog(",
    ):
        assert expected in rewritten


def test_build_agent_input_passes_contract_and_inherited_fidelity():
    contract = build_semantic_contract(_slice())
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2, 3],
        "semantic_contracts": [contract],
        "agent_outputs": {
            "agent4_decompiler": {
                "output": {
                    "source_files": ["/tmp/out/cgibin_main.c"],
                    "entry_function": "cgibin_main",
                    "fidelity": "real_with_dependency_stubs",
                    "semantic_gap": False,
                    "campaign_eligible": True,
                    "source_to_sink_complete": True,
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent6.json").read_text())

    input_data = build_agent_input("agent6_compiler", config, state)

    assert input_data["selected_contract_id"] == contract["contract_id"]
    assert "selected_contract" not in input_data
    assert "semantic_contracts" not in input_data
    assert "firmware_state_model" not in input_data
    assert input_data["inherited_fidelity"] == "real_with_dependency_stubs"
    assert input_data["campaign_eligible"] is True


def test_build_agent_input_passes_firmware_state_model():
    contract = build_semantic_contract(_slice())
    state_model = {"contract_id": contract["contract_id"], "environment_variables": [{"name": "QUERY_STRING"}]}
    state = {
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2, 3, 4],
        "semantic_contracts": [contract],
        "firmware_state_model": state_model,
        "agent_outputs": {
            "agent45_state_modeler": {
                "output": {
                    "firmware_state_model": state_model,
                    "source_files": ["/tmp/out/cgibin_main.c"],
                    "entry_function": "cgibin_main",
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent5.json").read_text())

    input_data = build_agent_input("agent5_fuzzer_generator", config, state)

    assert input_data["firmware_state_model"] == state_model


def test_contract_ranking_uses_evidence_not_hard_coded_entry_names():
    external_system_slice, external_system = _rankable_slice(
        "random_http_handler",
        "system",
        ["random_http_handler", "parse_request", "system"],
        receiver="http",
        category="execution",
        danger="critical",
    )
    hardcoded_name_slice, hardcoded_name = _rankable_slice(
        "hnap_main",
        "malloc",
        ["hnap_main", "malloc"],
        receiver="unknown",
        category="allocation",
        danger="medium",
    )
    internal_system_slice, internal_system = _rankable_slice(
        "internal_helper",
        "system",
        ["internal_helper", "system"],
        receiver="internal",
        category="execution",
        danger="critical",
        low=True,
    )

    ranked = rank_contract_candidates(
        [hardcoded_name_slice, internal_system_slice, external_system_slice],
        [hardcoded_name, internal_system, external_system],
        limit=3,
    )

    assert ranked[0]["entry"] == "random_http_handler"
    assert ranked[0]["sink"] == "system"
    assert ranked[0]["score_components"]["entry_reachability"] > ranked[1]["score_components"]["entry_reachability"]
    assert ranked[-1]["sink"] == "malloc"


def test_build_agent_input_limits_agent4_to_configured_top_k_contracts():
    s1, c1 = _rankable_slice("entry_http", "system", ["entry_http", "system"], receiver="http")
    s2, c2 = _rankable_slice("entry_socket", "strcpy", ["entry_socket", "parse", "strcpy"], receiver="socket", category="memory")
    s3, c3 = _rankable_slice("entry_unknown", "malloc", ["entry_unknown", "malloc"], receiver="unknown", category="allocation")
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2],
        "max_reconstruction_contracts": 2,
        "semantic_contracts": [c1, c2, c3],
        "agent_outputs": {
            "agent3_call_graph_slicer": {
                "output": {
                    "status": "success",
                    "slices": [s1, s2, s3],
                    "semantic_contracts": [c1, c2, c3],
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent4.json").read_text())

    input_data = build_agent_input("agent4_decompiler", config, state)

    assert "semantic_contracts" not in input_data
    assert "slices" not in input_data
    assert "ranked_contracts" not in input_data
    assert input_data["selected_contract"]["contract_id"] == c1["contract_id"]
    assert "reconstruction_control_flow_evidence" in input_data


def test_agent4_skip_gate_accepts_minimized_reconstruction_input(tmp_path):
    slice_item, contract = _rankable_slice("entry_http", "system", ["entry_http", "parse_request", "system"])
    export_dir = tmp_path / "export"
    decompile_dir = export_dir / "decompile"
    decompile_dir.mkdir(parents=True)
    for node in slice_item["path_nodes"]:
        addr = str(node["addr"]).removeprefix("0x")
        name = node["name"]
        (decompile_dir / f"{addr}.c").write_text(
            f"/* func-name: {name}\\n * func-address: {node['addr']} */\\nint {name}(void) {{ return 0; }}\\n",
            encoding="utf-8",
        )
    state = {
        "ida_export_dir": str(export_dir),
        "target_binary": "/tmp/fw.bin",
        "output_dir": str(tmp_path / "out"),
        "completed_phases": [1, 2],
        "max_reconstruction_contracts": 1,
        "semantic_contracts": [contract],
        "agent_outputs": {
            "agent3_call_graph_slicer": {
                "output": {
                    "status": "success",
                    "slices": [slice_item],
                    "semantic_contracts": [contract],
                }
            }
        },
    }
    config = pipeline_runner.load_agent_config("agent4_decompiler")

    runtime_input = build_agent_input("agent4_decompiler", config, state)
    prompt_input = pipeline_runner.build_llm_input_view("agent4_decompiler", runtime_input, state)
    skip_reason = pipeline_runner.should_skip_agent("agent4_decompiler", config, prompt_input, state)

    assert runtime_input["selected_contract"]["contract_id"] == contract["contract_id"]
    assert runtime_input["decompile_files"]
    assert "slices" not in runtime_input
    assert "slices" not in prompt_input
    assert skip_reason == ""


def test_agent4_skip_gate_reports_new_minimized_required_fields():
    config = pipeline_runner.load_agent_config("agent4_decompiler")

    missing_decompile = pipeline_runner.should_skip_agent(
        "agent4_decompiler",
        config,
        {"selected_contract": {"contract_id": "c1"}, "decompile_files": [], "ida_export_dir": "/tmp/export"},
        {},
    )
    missing_contract = pipeline_runner.should_skip_agent(
        "agent4_decompiler",
        config,
        {"selected_contract": {}, "decompile_files": [{"path": "/tmp/export/decompile/1000.c"}], "ida_export_dir": "/tmp/export"},
        {},
    )

    assert "decompile_files" in missing_decompile
    assert "selected_contract" in missing_contract
    assert "slices" not in missing_decompile
    assert "slices" not in missing_contract


def _write_varargs_decompile_pair(tmp_path):
    original_entry = tmp_path / "40D280.c"
    original_wrapper = tmp_path / "413394.c"
    original_entry.write_text(
        """
        int ssdpcgi_main(int a1) {
          char *v2;
          char *v3;
          char *v4;
          char *v5;
          char *v6;
          v2 = getenv("HTTP_ST");
          v3 = getenv("REMOTE_ADDR");
          v5 = getenv("REMOTE_PORT");
          v4 = getenv("SERVER_ID");
          if (v2 && v3 && v5 && v4) {
            v6 = "%s ssdpall %s:%s %s &";
            lxmldbc_system(v6);
          }
          return 0;
        }
        """,
        encoding="utf-8",
    )
    original_wrapper.write_text(
        """
        int lxmldbc_system(char *format, ...) {
          char s[1028];
          va_list arg;
          va_start(arg, format);
          vsnprintf(s, 0x400u, format, arg);
          return system(s);
        }
        """,
        encoding="utf-8",
    )
    return [
        {"function": "ssdpcgi_main", "addr": "0x40d280", "role": "entry", "path": str(original_entry)},
        {"function": "lxmldbc_system", "addr": "0x413394", "role": "intermediate", "path": str(original_wrapper)},
    ]


def _varargs_contract():
    _, contract = _rankable_slice("ssdpcgi_main", "system", ["ssdpcgi_main", "lxmldbc_system", "system"])
    contract["sink"]["vulnerability_classes"] = ["command_injection"]
    contract["vulnerability_likelihood"] = {
        "positive_evidence": [
            "REMOTE_ADDR, REMOTE_PORT, SERVER_ID are HTTP-controlled getenv values",
            "lxmldbc_system formats command with %s placeholders then calls system",
        ],
        "negative_evidence": ["decompiled callsite shows only lxmldbc_system(v6)"],
    }
    contract["input_dependency_hypothesis"] = {
        "confidence": "high",
        "explanation": "HTTP env values should influence the command formatted by lxmldbc_system.",
        "gap": "Decompiler may omit variadic arguments at the callsite.",
    }
    return contract


def test_agent4_semantic_evidence_collects_varargs_suspicion(tmp_path):
    decompile_files = _write_varargs_decompile_pair(tmp_path)
    evidence = pipeline_runner.collect_reconstruction_semantic_evidence(decompile_files, _varargs_contract())

    assert evidence["sources"][0]["api"] == "getenv"
    assert evidence["variadic_wrappers"][0]["function"] == "lxmldbc_system"
    suspicion = evidence["varargs_dataflow_suspicion"][0]
    assert suspicion["kind"] == "decompiled_varargs_callsite_suspicious"
    assert suspicion["callee"] == "lxmldbc_system"
    assert suspicion["format_placeholder_count"] == 4
    assert suspicion["visible_vararg_count"] == 0


def test_call_argument_count_evidence_detects_varargs_gap(tmp_path):
    decompile_files = _write_varargs_decompile_pair(tmp_path)
    evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, _varargs_contract(), tmp_path)

    risk = evidence["unresolved_argument_count_risks"][0]
    assert risk["kind"] == "decompiled_callsite_argument_count_incomplete"
    assert risk["callee"] == "lxmldbc_system"
    assert risk["visible_decompile_arg_count"] == 1
    assert risk["required_arg_count"] == 5
    assert any(item["source"] == "format_placeholder_required" for item in risk["required_sources"])


def test_call_argument_count_evidence_uses_mips_o32_asm_stack_argument(tmp_path):
    decompile_files = _write_varargs_decompile_pair(tmp_path)
    (tmp_path / "40D280.asm").write_text(
        """
        40D2A0: la    $a0, fmt
        40D2A4: move  $a1, $s0
        40D2A8: move  $a2, $s1
        40D2AC: move  $a3, $s2
        40D2B0: sw    $s3, 0x10($sp)
        40D2B4: jal   lxmldbc_system
        40D2B8: nop
        """,
        encoding="utf-8",
    )

    evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, _varargs_contract(), tmp_path)

    asm = [
        item
        for item in evidence["asm_argument_findings"]
        if item.get("callee") == "lxmldbc_system" and item.get("asm_min_arg_count")
    ][0]
    assert asm["asm_min_arg_count"] == 5
    assert asm["register_args"] == ["a0", "a1", "a2", "a3"]
    assert asm["stack_args"] == ["sp+0x10"]
    risk = evidence["unresolved_argument_count_risks"][0]
    assert any(item["source"] == "mips_o32_asm" for item in risk["required_sources"])


def test_call_argument_count_evidence_treats_extern_asm_as_unavailable(tmp_path):
    decompile_files = _write_varargs_decompile_pair(tmp_path)
    (tmp_path / "40D280.asm").write_text(
        """
        /*
         * export-type: disassembly-fallback
         */
        40D280: .extern ssdpcgi_main
        """,
        encoding="utf-8",
    )

    evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, _varargs_contract(), tmp_path)

    assert any(
        item.get("caller") == "ssdpcgi_main" and item.get("asm_status") == "unavailable"
        for item in evidence["asm_argument_findings"]
    )
    risk = evidence["unresolved_argument_count_risks"][0]
    assert all(item["source"] != "mips_o32_asm" for item in risk["required_sources"])


def test_call_argument_count_evidence_marks_path_indirect_call_unresolved(tmp_path):
    caller = tmp_path / "caller.c"
    helper = tmp_path / "helper.c"
    caller.write_text("int caller(void) { int x = 1; return fp(x); }\n", encoding="utf-8")
    helper.write_text("int helper(int a0) { return a0; }\n", encoding="utf-8")
    (tmp_path / "1000.asm").write_text(
        """
        1000: move  $a0, $s0
        1004: jalr  $t9
        1008: nop
        """,
        encoding="utf-8",
    )
    decompile_files = [
        {"function": "caller", "addr": "0x1000", "role": "entry", "path": str(caller)},
        {"function": "helper", "addr": "0x2000", "role": "intermediate", "path": str(helper)},
    ]

    evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, {"call_path": ["caller"]}, tmp_path)

    risk = evidence["unresolved_argument_count_risks"][0]
    assert risk["kind"] == "indirect_call_argument_count_unresolved"
    assert risk["callee"] == "<indirect>"
    assert risk["affects_source_to_sink_argument"] is True


def test_call_argument_count_evidence_body_use_is_diagnostic_not_prototype_only_hard_fail(tmp_path):
    caller = tmp_path / "caller.c"
    callee = tmp_path / "helper.c"
    caller.write_text("int caller(void) { int x = 1; return helper(x); }\n", encoding="utf-8")
    callee.write_text("int helper(int first, int unused) { return first; }\n", encoding="utf-8")
    decompile_files = [
        {"function": "caller", "addr": "0x1000", "role": "entry", "path": str(caller)},
        {"function": "helper", "addr": "0x2000", "role": "intermediate", "path": str(callee)},
    ]

    evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, {"call_path": ["caller", "helper"]}, tmp_path)

    helper = [item for item in evidence["callee_signature_findings"] if item["function"] == "helper"][0]
    assert helper["diagnostic"] == "callee_signature_body_mismatch"
    assert evidence.get("unresolved_argument_count_risks") in (None, [])


def test_call_argument_count_evidence_body_used_formals_can_require_arguments(tmp_path):
    caller = tmp_path / "caller.c"
    callee = tmp_path / "helper.c"
    caller.write_text("int caller(void) { int x = 1; return helper(x); }\n", encoding="utf-8")
    callee.write_text("int helper(int a0, int a1, int a2) { return a0 + a1 + a2; }\n", encoding="utf-8")
    decompile_files = [
        {"function": "caller", "addr": "0x1000", "role": "entry", "path": str(caller)},
        {"function": "helper", "addr": "0x2000", "role": "intermediate", "path": str(callee)},
    ]

    evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, {"call_path": ["caller", "helper"]}, tmp_path)

    risk = evidence["unresolved_argument_count_risks"][0]
    assert risk["callee"] == "helper"
    assert risk["required_arg_count"] == 3
    assert any(item["source"] == "callee_body_formal_or_vararg_use" for item in risk["required_sources"])


def test_reconstruction_gate_downgrades_path_indirect_argument_count_risk(tmp_path):
    source = tmp_path / "caller.c"
    source.write_text("int caller(void) { return 0; }\n", encoding="utf-8")
    contract = {"contract_id": "c-indirect", "call_path": ["caller"], "sink": {"vulnerability_classes": ["command_injection"]}}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "call_argument_count_evidence": {
            "version": 1,
            "unresolved_argument_count_risks": [
                {
                    "kind": "indirect_call_argument_count_unresolved",
                    "function": "caller",
                    "callee": "<indirect>",
                    "call_instruction": "jalr $t9",
                    "affects_source_to_sink_argument": True,
                }
            ],
        },
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output, status="fail", violations=["argument_count_unresolved"])

    result = run_reconstruction_gate({"semantic_contracts": [contract]}, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert output["source_to_sink_complete"] is False
    assert "argument_count_unresolved" in output["reconstruction_fidelity"]["violations"]


def test_reconstruction_gate_downgrades_unresolved_varargs_dataflow(tmp_path):
    decompile_files = _write_varargs_decompile_pair(tmp_path)
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        """
        #include <stdarg.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        int lxmldbc_system(char *format, ...);
        int ssdpcgi_main(int a1) {
          char *v2 = getenv("HTTP_ST");
          char *v3 = getenv("REMOTE_ADDR");
          char *v5 = getenv("REMOTE_PORT");
          char *v4 = getenv("SERVER_ID");
          char *v6 = "%s ssdpall %s:%s %s &";
          if (a1 == 2 && v2 && v3 && v5 && v4)
            lxmldbc_system(v6);
          return 0;
        }
        int lxmldbc_system(char *format, ...) {
          char s[1028];
          va_list arg;
          va_start(arg, format);
          vsnprintf(s, sizeof(s), format, arg);
          va_end(arg);
          return system(s);
        }
        """,
        encoding="utf-8",
    )
    contract = _varargs_contract()
    argument_evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, contract, tmp_path)
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_source_refs": decompile_files,
        "call_argument_count_evidence": argument_evidence,
        "reconstruction_semantic_evidence": pipeline_runner.collect_reconstruction_semantic_evidence(
            decompile_files, contract, argument_evidence
        ),
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(
        output,
        status="fail",
        violations=["varargs_dataflow_unresolved", "argument_count_unresolved"],
    )

    result = run_reconstruction_gate({"semantic_contracts": [contract]}, output)

    assert result["status"] == "fail"
    assert output["campaign_eligible"] is False
    assert output["source_to_sink_complete"] is False
    assert "varargs_dataflow_unresolved" in output["reconstruction_fidelity"]["violations"]
    assert "argument_count_unresolved" in output["reconstruction_fidelity"]["violations"]


def test_reconstruction_gate_accepts_recovered_varargs_arguments(tmp_path):
    decompile_files = _write_varargs_decompile_pair(tmp_path)
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        """
        #include <stdarg.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        int lxmldbc_system(char *format, ...);
        int ssdpcgi_main(int a1) {
          char *v2 = getenv("HTTP_ST");
          char *v3 = getenv("REMOTE_ADDR");
          char *v5 = getenv("REMOTE_PORT");
          char *v4 = getenv("SERVER_ID");
          char *script = "/etc/scripts/ssdpcgi.sh";
          char *v6 = "%s ssdpall %s:%s %s &";
          if (a1 == 2 && v2 && v3 && v5 && v4)
            lxmldbc_system(v6, script, v3, v5, v4);
          return 0;
        }
        int lxmldbc_system(char *format, ...) {
          char s[1028];
          va_list arg;
          va_start(arg, format);
          vsnprintf(s, sizeof(s), format, arg);
          va_end(arg);
          return system(s);
        }
        """,
        encoding="utf-8",
    )
    contract = _varargs_contract()
    argument_evidence = pipeline_runner.collect_call_argument_count_evidence(decompile_files, contract, tmp_path)
    output = {
        "status": "success",
        "source_files": [str(source)],
        "reconstruction_source_refs": decompile_files,
        "call_argument_count_evidence": argument_evidence,
        "reconstruction_semantic_evidence": pipeline_runner.collect_reconstruction_semantic_evidence(
            decompile_files, contract, argument_evidence
        ),
        "fidelity": "real_no_stubs",
        "semantic_gap": False,
        "campaign_eligible": True,
        "source_to_sink_complete": True,
        "critical_semantic_stubs": [],
    }
    _attach_llm_validation(output)

    result = run_reconstruction_gate({"semantic_contracts": [contract]}, output)

    assert result["status"] == "pass"
    assert output["campaign_eligible"] is True
    assert output["source_to_sink_complete"] is True
    assert output["reconstruction_fidelity"]["llm_validator"] is True


def test_build_agent_input_prefers_agent35_likelihood_for_agent4_top_k():
    s1, c1 = _rankable_slice("entry_http_a", "system", ["entry_http_a", "system"], receiver="http")
    s2, c2 = _rankable_slice("entry_http_b", "system", ["entry_http_b", "system"], receiver="http")
    c1["vulnerability_likelihood"] = {
        "rank": 2,
        "score": 95,
        "label": "high",
        "recommended_for_reconstruction": True,
        "primary_reason": "strong but second-ranked evidence",
    }
    c2["vulnerability_likelihood"] = {
        "rank": 1,
        "score": 80,
        "label": "medium",
        "recommended_for_reconstruction": True,
        "primary_reason": "first-ranked LLM candidate",
    }
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2],
        "max_reconstruction_contracts": 1,
        "semantic_contracts": [c1, c2],
        "agent_outputs": {
            "agent3_call_graph_slicer": {
                "output": {
                    "status": "success",
                    "slices": [s1, s2],
                    "semantic_contracts": [c1, c2],
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent4.json").read_text())

    input_data = build_agent_input("agent4_decompiler", config, state)

    assert input_data["selected_contract"]["contract_id"] == c2["contract_id"]
    assert "ranked_contracts" not in input_data
    assert input_data["selected_contract"]["vulnerability_likelihood"]["primary_reason"] == "first-ranked LLM candidate"


def test_build_agent_input_falls_back_to_deterministic_ranking_without_agent35_likelihood():
    external_system_slice, external_system = _rankable_slice(
        "random_http_handler",
        "system",
        ["random_http_handler", "parse_request", "system"],
        receiver="http",
        category="execution",
        danger="critical",
    )
    allocation_slice, allocation_contract = _rankable_slice(
        "hnap_main",
        "malloc",
        ["hnap_main", "malloc"],
        receiver="unknown",
        category="allocation",
        danger="medium",
    )
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2],
        "max_reconstruction_contracts": 1,
        "semantic_contracts": [allocation_contract, external_system],
        "agent_outputs": {
            "agent3_call_graph_slicer": {
                "output": {
                    "status": "success",
                    "slices": [allocation_slice, external_system_slice],
                    "semantic_contracts": [allocation_contract, external_system],
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent4.json").read_text())

    input_data = build_agent_input("agent4_decompiler", config, state)

    assert input_data["selected_contract"]["contract_id"] == external_system["contract_id"]


def test_semantic_analyst_input_is_bounded_to_budget():
    s1, c1 = _rankable_slice("entry_http", "system", ["entry_http", "system"], receiver="http")
    s2, c2 = _rankable_slice("entry_socket", "strcpy", ["entry_socket", "parse", "strcpy"], receiver="socket", category="memory")
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2],
        "semantic_analysis_mode": "llm",
        "semantic_analysis_budget": 1,
        "semantic_contracts": [c1, c2],
        "agent_outputs": {
            "agent3_call_graph_slicer": {
                "output": {
                    "status": "success",
                    "slices": [s1, s2],
                    "semantic_contracts": [c1, c2],
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent35.json").read_text())

    input_data = build_agent_input("agent35_semantic_analyst", config, state)

    assert input_data["semantic_analysis_mode"] == "llm"
    assert input_data["semantic_analysis_budget"] == 1
    assert len(input_data["analysis_candidates"]) == 1
    assert input_data["analysis_candidates"][0]["contract_id"] == c1["contract_id"]
    assert "slices" not in input_data
    assert "semantic_contracts" not in input_data
    assert input_data["candidate_summary"]["candidate_count"] == 1
    assert input_data["candidate_summary"]["total_slices_available"] == 2
    assert input_data["candidate_summary"]["total_contracts_available"] == 2


def test_semantic_analyst_budget_preserves_entry_coverage():
    s1, c1 = _rankable_slice("entry_a", "system", ["entry_a", "system"], receiver="http")
    s2, c2 = _rankable_slice(
        "entry_a", "open", ["entry_a", "parse_path", "open"], receiver="http", category="file_access"
    )
    s3, c3 = _rankable_slice(
        "entry_b", "malloc", ["entry_b", "malloc"], receiver="http", category="allocation"
    )
    state = {
        "ida_export_dir": "/tmp/export",
        "target_binary": "/tmp/fw.bin",
        "output_dir": "/tmp/out",
        "completed_phases": [1, 2],
        "semantic_analysis_mode": "llm",
        "semantic_analysis_budget": 2,
        "semantic_contracts": [c1, c2, c3],
        "agent_outputs": {
            "agent3_call_graph_slicer": {
                "output": {
                    "status": "success",
                    "slices": [s1, s2, s3],
                    "semantic_contracts": [c1, c2, c3],
                }
            }
        },
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent35.json").read_text())

    input_data = build_agent_input("agent35_semantic_analyst", config, state)

    assert {candidate["entry"]["name"] for candidate in input_data["analysis_candidates"]} == {"entry_a", "entry_b"}
    assert input_data["candidate_summary"]["selected_entry_count"] == 2
    assert all("budget_selection_stage" not in candidate for candidate in input_data["analysis_candidates"])


def test_semantic_evidence_bundle_limits_snippets(tmp_path):
    files = []
    path = ["entry_http", "parse_request", "auth_check", "build_cmd", "system", "cleanup"]
    for idx, name in enumerate(path):
        p = tmp_path / f"{idx:x}.c"
        p.write_text(
            "/*\n"
            f" * func-name: {name}\n"
            f" * func-address: 0x{idx:x}\n"
            " */\n"
            + ("A" * 5000),
            encoding="utf-8",
        )
        files.append(str(p))
    slice_item, contract = _rankable_slice("entry_http", "system", path, receiver="http")
    for idx, node in enumerate(slice_item["path_nodes"]):
        node["addr"] = f"0x{idx:x}"
    ranked = {
        "rank": 1,
        "score": 1,
        "score_components": {},
        "contract_id": contract["contract_id"],
        "entry": "entry_http",
        "sink": "system",
        "call_path": path,
        "slice": slice_item,
        "contract": contract,
    }
    export = tmp_path / "export"
    decompile = export / "decompile"
    decompile.mkdir(parents=True)
    for idx, src in enumerate(files):
        (decompile / f"{idx:X}.c").write_text(Path(src).read_text(encoding="utf-8"), encoding="utf-8")

    bundle = build_semantic_evidence_bundle(ranked, str(export), max_snippets=3, max_snippet_chars=1200)

    assert len(bundle["evidence_windows"]) == 3
    assert all(len(item["text"]) <= 1200 for item in bundle["evidence_windows"])


def test_prompt_budget_report_records_field_sizes():
    report = build_prompt_budget_report(
        "agent35_semantic_analyst",
        {"analysis_candidates": [{"contract_id": "c1"}], "small": "x"},
        "{}",
        "prompt",
        300000,
    )

    assert report["agent_id"] == "agent35_semantic_analyst"
    assert report["candidate_count"] == 1
    assert report["field_sizes"]["analysis_candidates"] > report["field_sizes"]["small"]


def test_llm_prompt_views_use_agent_specific_allowlists(tmp_path):
    full_contract = {
        "contract_id": "c1",
        "entry": {"name": "entry", "address": "0x1", "extra": "drop"},
        "sink": {"name": "system", "vulnerability_classes": ["command_injection"]},
        "call_path": ["entry", "system"],
        "input_channel": {"kind": "environment", "delivery": ["envp"]},
        "input_dependency_hypothesis": {
            "chain": ["HTTP_ST", "system"],
            "transformations": ["concat"],
            "sink_argument_expression": "cmd=HTTP_ST",
            "confidence": "high",
        },
        "large_unused_field": "x" * 1000,
    }
    runtime = {
        "ida_export_dir": "/tmp/ida",
        "output_dir": str(tmp_path),
        "selected_contract": full_contract,
        "decompile_files": [{"path": str(tmp_path / "entry.c"), "function": "entry"}],
        "reconstruction_control_flow_evidence": {
            "functions": [
                {
                    "function": "entry",
                    "required_label_blocks": [
                        {"label": "LABEL_10", "block": "LABEL_10:\n  v6 = 0;\n  goto LABEL_48;"}
                    ],
                    "collector_diagnostics": ["drop"],
                }
            ]
        },
        "reconstruction_semantic_evidence": {
            "sources": [{"function": "entry", "variable": "v1", "api": "getenv", "name": "HTTP_ST"}],
            "varargs_dataflow_suspicion": [
                {
                    "kind": "decompiled_varargs_callsite_suspicious",
                    "function": "entry",
                    "callee": "lxmldbc_system",
                    "format_argument": "fmt",
                    "format_placeholder_count": 1,
                    "visible_vararg_count": 0,
                }
            ],
        },
        "call_argument_count_evidence": {
            "version": 1,
            "unresolved_argument_count_risks": [
                {
                    "kind": "decompiled_callsite_argument_count_incomplete",
                    "function": "entry",
                    "callee": "lxmldbc_system",
                    "visible_decompile_arg_count": 1,
                    "required_arg_count": 2,
                }
            ],
        },
        "source_files": [str(tmp_path / "entry.c")],
        "entry_function": "entry",
        "firmware_state_model_path": str(tmp_path / "firmware_state_model.json"),
        "firmware_state_model": {"large": "drop"},
        "fuzzer_driver": str(tmp_path / "driver.c"),
        "hook_runtime_sources": [str(tmp_path / "firmfuzz_sink_hooks.c")],
        "hook_rewrite_report": str(tmp_path / "hook_rewrite_report.json"),
        "campaign_eligible": True,
        "reconstruction_fidelity": {"status": "passed", "violations": []},
    }

    agent35 = pipeline_runner.build_llm_input_view(
        "agent35_semantic_analyst",
        {"analysis_candidates": [{"contract_id": "c1"}], "candidate_summary": {"total": 1}, "slices": [1]},
        {},
    )
    agent4 = pipeline_runner.build_llm_input_view("agent4_decompiler", runtime, {})
    agent5 = pipeline_runner.build_llm_input_view("agent5_fuzzer_generator", runtime, {})
    agent6 = pipeline_runner.build_llm_input_view("agent6_compiler", runtime, {})

    assert set(agent35) == {"input_view_version", "candidate_summary", "analysis_candidates"}
    assert set(agent4) == {
        "input_view_version",
        "ida_export_dir",
        "output_dir",
        "selected_contract",
        "decompile_files",
        "reconstruction_control_flow_evidence",
        "reconstruction_semantic_evidence",
        "call_argument_count_evidence",
    }
    assert agent4["reconstruction_semantic_evidence"]["sources"][0]["name"] == "HTTP_ST"
    assert agent4["call_argument_count_evidence"]["unresolved_argument_count_risks"][0]["callee"] == "lxmldbc_system"
    assert "large_unused_field" not in json.dumps(agent4)
    assert set(agent5) == {
        "input_view_version",
        "source_files",
        "entry_function",
        "output_dir",
        "firmware_state_model_path",
    }
    assert "firmware_state_model" not in agent5
    assert set(agent6) == {
        "input_view_version",
        "fuzzer_driver",
        "source_files",
        "hook_runtime_sources",
        "output_dir",
        "upstream_quality_guard",
        "hook_rewrite_report",
    }


def test_prompt_input_manifest_records_runtime_fields_omitted_from_prompt(tmp_path):
    runtime = {
        "source_files": [str(tmp_path / "a.c")],
        "entry_function": "entry",
        "output_dir": str(tmp_path),
        "firmware_state_model_path": str(tmp_path / "firmware_state_model.json"),
        "firmware_state_model": {"large": "runtime-only"},
        "selected_contract": {"contract_id": "c1"},
    }
    prompt = pipeline_runner.build_llm_input_view("agent5_fuzzer_generator", runtime, {})

    manifest = pipeline_runner.build_prompt_input_manifest(
        "agent5_fuzzer_generator",
        runtime,
        prompt,
    )

    assert manifest["prompt_input_chars"] < manifest["runtime_input_chars"]
    assert "firmware_state_model" in manifest["omitted_from_prompt"]
    assert "selected_contract" in manifest["omitted_from_prompt"]
    assert "firmware_state_model_path" in manifest["prompt_input_keys"]


def test_merge_agent35_batch_outputs_global_top_k():
    merged = merge_agent35_batch_outputs(
        [
            {
                "status": "success",
                "semantic_enrichments": [{"contract_id": "c1"}],
                "candidate_rankings": [
                    {"contract_id": "c1", "rank": 2, "score": 80, "recommended_for_reconstruction": True}
                ],
            },
            {
                "status": "success",
                "semantic_enrichments": [{"contract_id": "c2"}],
                "candidate_rankings": [
                    {"contract_id": "c2", "rank": 1, "score": 90, "recommended_for_reconstruction": True}
                ],
            },
        ]
    )

    assert merged["status"] == "success"
    assert [r["contract_id"] for r in merged["candidate_rankings"]] == ["c2", "c1"]
    assert merged["top_k_contract_ids"] == ["c2", "c1"]
    assert len(merged["semantic_enrichments"]) == 2


def test_merge_semantic_enrichments_patches_contract_without_changing_edges():
    contract = build_semantic_contract(_slice())
    state = {"semantic_contracts": [contract]}
    original_edges = list(contract["required_call_edges"])
    output = {
        "status": "success",
        "semantic_enrichments": [
            {
                "contract_id": contract["contract_id"],
                "confidence": "high",
                "semantic_obligations_patch": [
                    {
                        "function": "parse_request",
                        "role": "parser",
                        "obligation": "preserve",
                        "reason": "parse_request copies QUERY_STRING into command buffer",
                        "evidence": "parse_request uses QUERY_STRING",
                    }
                ],
                "input_dependency_hypothesis": {
                    "source": "QUERY_STRING",
                    "sink_argument": "system arg0",
                    "confidence": "high",
                    "evidence": ["parse_request uses QUERY_STRING"],
                },
                "suggested_edges": [{"caller": "dispatch", "callee": "handler", "evidence": "handler table"}],
                "risk_flags": ["sink_arg_unproven"],
                "evidence": ["parse_request uses QUERY_STRING"],
            }
        ],
    }

    summary = merge_semantic_enrichments(state, output)

    assert summary["merged"] == 1
    assert state["semantic_contracts"][0]["required_call_edges"] == original_edges
    assert state["semantic_contracts"][0]["input_dependency_hypothesis"]["confidence"] == "high"
    assert "sink_arg_unproven" in state["semantic_contracts"][0]["risk_flags"]
    patched = {
        o["function"]: o
        for o in state["semantic_contracts"][0]["semantic_obligations"]
    }
    assert patched["parse_request"]["role"] == "parser"


def test_merge_semantic_enrichments_adds_likelihood_ranking_without_changing_edges():
    contract = build_semantic_contract(_slice())
    state = {"semantic_contracts": [contract]}
    original_edges = list(contract["required_call_edges"])
    output = {
        "status": "success",
        "semantic_enrichments": [],
        "candidate_rankings": [
            {
                "contract_id": contract["contract_id"],
                "rank": 1,
                "vulnerability_likelihood": "high",
                "score": 87,
                "primary_reason": "QUERY_STRING flows to command builder before system",
                "positive_evidence": ["parse_request uses QUERY_STRING"],
                "negative_evidence": [],
                "missing_evidence": ["real firmware replay"],
                "recommended_for_reconstruction": True,
            },
            {
                "contract_id": "contract_unknown",
                "rank": 2,
                "vulnerability_likelihood": "high",
                "score": 100,
                "recommended_for_reconstruction": True,
            },
        ],
        "top_k_contract_ids": [contract["contract_id"], "contract_unknown"],
    }

    summary = merge_semantic_enrichments(state, output)

    likelihood = state["semantic_contracts"][0]["vulnerability_likelihood"]
    assert summary["ranked"] == 1
    assert summary["recommended"] == 1
    assert summary["top_k_contract_ids"] == [contract["contract_id"]]
    assert likelihood["label"] == "high"
    assert likelihood["score"] == 87
    assert likelihood["recommended_for_reconstruction"] is True
    assert state["semantic_contracts"][0]["required_call_edges"] == original_edges
    assert output["candidate_rankings"][0]["contract_id"] == contract["contract_id"]


def test_enriched_input_dependency_affects_deterministic_ranking():
    s1, c1 = _rankable_slice("entry_a", "system", ["entry_a", "system"], receiver="http")
    s2, c2 = _rankable_slice("entry_b", "system", ["entry_b", "system"], receiver="http")
    c2["input_dependency_hypothesis"] = {"confidence": "high", "source": "HTTP_PARAM", "sink_argument": "arg0"}

    ranked = rank_contract_candidates([s1, s2], [c1, c2], limit=2)

    assert ranked[0]["contract_id"] == c2["contract_id"]
    assert ranked[0]["score_components"]["llm_input_dependency"] == 30


def test_build_agent_input_passes_fuzz_campaign_controls():
    state = {
        "output_dir": "/tmp/out",
        "completed_phases": [],
        "agent_outputs": {},
        "fuzz_max_total_time": 43200,
        "fuzz_continue_on_crash": True,
        "fuzz_max_crashes": 99,
        "fuzz_detect_leaks": False,
    }
    config = json.loads((Path(__file__).parent.parent / "agents" / "agent8.json").read_text())

    input_data = build_agent_input("agent8_fuzzer_runner", config, state)

    assert input_data["max_total_time"] == 43200
    assert input_data["continue_on_crash"] is True
    assert input_data["max_crashes"] == 99
    assert input_data["detect_leaks"] is False


def test_agent3_to_agent8_inputs_prune_redundant_payloads(tmp_path):
    source = tmp_path / "target.c"
    source.write_text("int cgibin_main(void) { return 0; }\n", encoding="utf-8")
    state_model_path = tmp_path / "firmware_state_model.json"
    state_model_path.write_text(
        json.dumps(
            {
                "contract_id": "",
                "environment_variables": [{"name": "QUERY_STRING"}],
                "filesystem_fixtures": [],
                "path_remaps": [],
                "input_channels": [{"kind": "envp"}],
                "sink_observation": [],
                "reset_policy": {"reset_before_each_testcase": True},
            }
        ),
        encoding="utf-8",
    )
    slice_item = _slice()
    contract = build_semantic_contract(slice_item)
    state_model = json.loads(state_model_path.read_text())
    state_model["contract_id"] = contract["contract_id"]
    state_model_path.write_text(json.dumps(state_model), encoding="utf-8")
    state = {
        "ida_export_dir": str(tmp_path / "export"),
        "target_binary": "/tmp/fw.bin",
        "output_dir": str(tmp_path / "out"),
        "completed_phases": [1, 2, 3, 4, 5, 6, 7],
        "semantic_contracts": [contract],
        "firmware_state_model": state_model,
        "agent_outputs": {
            "agent1_entry_identifier": {"output": {"entry_points": [{"name": "cgibin_main", "address": "0x1000"}]}},
            "agent2_sink_identifier": {"output": {"sink_functions": [{"name": "system", "address": "0x3000"}]}},
            "agent3_call_graph_slicer": {
                "output": {"status": "success", "slices": [slice_item], "semantic_contracts": [contract]}
            },
            "agent4_decompiler": {
                "output": {
                    "source_files": [str(source)],
                    "entry_function": "cgibin_main",
                    "fidelity": "real_no_stubs",
                    "semantic_gap": False,
                    "campaign_eligible": True,
                    "source_to_sink_complete": True,
                }
            },
            "agent45_state_modeler": {"output": {"firmware_state_model_path": str(state_model_path)}},
            "agent5_fuzzer_generator": {
                "output": {
                    "fuzzer_driver": str(tmp_path / "driver.c"),
                    "hook_runtime_sources": [str(tmp_path / "firmfuzz_sink_hooks.c")],
                    "hook_rewrite_report": str(tmp_path / "hook_rewrite_report.json"),
                    "hook_enforcement_status": "success",
                }
            },
            "agent6_compiler": {
                "output": {
                    "binary_path": str(tmp_path / "fuzzer"),
                    "compilation_status": "success",
                    "campaign_eligible": True,
                }
            },
            "agent7_seed_generator": {"output": {"seed_dir": str(tmp_path / "seeds")}},
        },
    }
    forbidden_common = {"agent_outputs", "pipeline_state", "semantic_contracts", "source_to_sink_contract"}
    for agent_id in [
        "agent3_call_graph_slicer",
        "agent35_semantic_analyst",
        "agent4_decompiler",
        "agent45_state_modeler",
        "agent5_fuzzer_generator",
        "agent6_compiler",
        "agent7_seed_generator",
        "agent8_fuzzer_runner",
    ]:
        config = json.loads((Path(__file__).parent.parent / "agents" / f"{agent_id.split('_')[0]}.json").read_text())
        if agent_id == "agent35_semantic_analyst":
            config = json.loads((Path(__file__).parent.parent / "agents" / "agent35.json").read_text())
        elif agent_id == "agent45_state_modeler":
            config = json.loads((Path(__file__).parent.parent / "agents" / "agent45.json").read_text())
        input_data = build_agent_input(agent_id, config, state)
        assert not (forbidden_common & set(input_data)), agent_id
        if agent_id in {"agent35_semantic_analyst", "agent7_seed_generator"}:
            assert "slices" not in input_data
        if agent_id == "agent6_compiler":
            assert "selected_contract" not in input_data
            assert "firmware_state_model" not in input_data
            assert input_data["selected_contract_id"] == contract["contract_id"]
            assert input_data["hook_runtime_sources"] == [str(tmp_path / "firmfuzz_sink_hooks.c")]
        if agent_id == "agent8_fuzzer_runner":
            assert "firmware_state_model" not in input_data
            assert input_data["firmware_state_model_path"] == str(state_model_path)


def test_parse_libfuzzer_done_seconds_uses_final_done_line():
    output = """
    #1024 pulse cov: 1
    Done 100 runs in 12 second(s)
    #2048 pulse cov: 2
    Done 418536965 runs in 43201 second(s)
    """

    assert parse_libfuzzer_done_seconds(output) == 43201


def test_fuzzer_runner_injects_general_filesystem_sandbox_env(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    env_capture = tmp_path / "captured_env.json"
    binary.write_text(
        f"""#!/bin/sh
python3 - <<'PY'
import json, os
path = {str(env_capture)!r}
json.dump({{
    "rw": os.environ.get("FIRMFUZZ_FS_RW_BASE"),
    "ro": os.environ.get("FIRMFUZZ_FS_RO_BASE"),
    "worker": os.environ.get("FIRMFUZZ_WORKER_ID"),
    "state_model": os.environ.get("FIRMFUZZ_STATE_MODEL"),
}}, open(path, "w"))
PY
exit 0
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 1,
            "firmware_state_model": {
                "filesystem_fixtures": [{"firmware_path": "/etc/config/app"}],
                "path_remaps": [{"firmware_prefix": "/etc/config"}],
                "filesystem_sandbox_policy": {
                    "enabled": True,
                    "method": "worker_rw_with_shared_ro_fallback",
                    "rw_base_env": "FIRMFUZZ_FS_RW_BASE",
                    "ro_base_env": "FIRMFUZZ_FS_RO_BASE",
                    "worker_id_env": "FIRMFUZZ_WORKER_ID",
                    "default_rw_root": str(tmp_path / "out" / "fs_workers"),
                    "default_ro_root": str(tmp_path / "out" / "fs_ro"),
                },
            },
        },
        timeout_seconds=5,
    )

    captured = json.loads(env_capture.read_text(encoding="utf-8"))
    assert ok is True
    assert output["run_status"] == "completed"
    assert captured["rw"] and Path(captured["rw"]).exists()
    assert captured["ro"] and Path(captured["ro"]).exists()
    assert captured["worker"]
    assert captured["state_model"]


def test_fuzzer_runner_loads_firmware_state_model_from_path(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    env_capture = tmp_path / "captured_env.json"
    binary.write_text(
        f"""#!/bin/sh
python3 - <<'PY'
import json, os
json.dump({{"state_model": os.environ.get("FIRMFUZZ_STATE_MODEL")}}, open({str(env_capture)!r}, "w"))
PY
exit 0
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")
    model_path = tmp_path / "firmware_state_model.json"
    model_path.write_text(
        json.dumps(
            {
                "contract_id": "contract_path_only",
                "filesystem_sandbox_policy": {"enabled": False},
                "vulnerability_model": {"primary_class": "", "classes": [], "required_observations": []},
            }
        ),
        encoding="utf-8",
    )

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 1,
            "firmware_state_model_path": str(model_path),
        },
        timeout_seconds=5,
    )

    captured = json.loads(env_capture.read_text(encoding="utf-8"))
    assert ok is True
    assert output["run_status"] == "completed"
    assert captured["state_model"] == str(model_path)


def test_fuzzer_runner_summarizes_vulnerability_evidence_from_sink_report(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        """#!/bin/sh
cat > "$FIRMFUZZ_SINK_REPORT" <<'EOF'
{"vulnerability_class":"command_injection","sink":"system","execution_sink_argument":"id;whoami","fuzz_byte_argument_influence":true,"shell_metacharacter_preservation":true,"observation_source":"runtime_hook","input_digest":"abc"}
EOF
exit 0
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 1,
            "firmware_state_model": {
                "contract_id": "contract_cmd",
                "vulnerability_model": {
                    "primary_class": "command_injection",
                    "classes": ["command_injection"],
                    "required_observations": [
                        "execution_sink_argument",
                        "fuzz_byte_argument_influence",
                        "shell_metacharacter_preservation",
                    ],
                },
            },
        },
        timeout_seconds=5,
    )

    assert ok is True
    evidence = output["vulnerability_evidence"]
    assert evidence["contract_id"] == "contract_cmd"
    assert evidence["primary_class"] == "command_injection"
    assert evidence["evidence_status"] == "candidate"
    assert evidence["missing_requirements"] == []


def test_hook_runtime_bounds_and_escapes_sink_observations(tmp_path):
    cc = shutil.which("cc")
    if not cc:
        return
    (tmp_path / "firmfuzz_sink_hooks.h").write_text(pipeline_runner._hook_runtime_header(), encoding="utf-8")
    (tmp_path / "firmfuzz_sink_hooks.c").write_text(
        pipeline_runner._hook_runtime_source("contract_bounds"),
        encoding="utf-8",
    )
    long_path = "/" + ("A" * 80)
    (tmp_path / "driver.c").write_text(
        f'''#include "firmfuzz_sink_hooks.h"

int main(void) {{
    sink_hook_system("id;echo FIRMFUZZ\\nMARKER");
    sink_hook_system("id;echo FIRMFUZZ\\nMARKER");
    sink_hook_open("{long_path}", 0);
    sink_hook_connect(0, 0, 0);
    return 0;
}}
''',
        encoding="utf-8",
    )
    binary = tmp_path / "driver"
    subprocess.run(
        [cc, "-I", str(tmp_path), str(tmp_path / "firmfuzz_sink_hooks.c"), str(tmp_path / "driver.c"), "-o", str(binary)],
        check=True,
        capture_output=True,
        text=True,
    )
    report = tmp_path / "sink_observation_report.json"
    env = os.environ.copy()
    env.update(
        {
            "FIRMFUZZ_SINK_REPORT": str(report),
            "FIRMFUZZ_SINK_MAX_RECORDS": "2",
            "FIRMFUZZ_SINK_MAX_SAMPLE_BYTES": "16",
        }
    )
    subprocess.run([str(binary)], check=True, env=env, capture_output=True, text=True)

    raw_lines = report.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in raw_lines]
    assert len(records) == 2
    assert records[0]["sink"] == "system"
    assert records[0]["argument_sample"] == "id;echo FIRMFUZZ"
    assert records[0]["shell_metacharacter_preservation"] is True
    assert records[1]["sink"] == "open"
    assert len(records[1]["path_sample"]) == 16
    assert records[1]["truncated"] is True


def test_agent5_enforcement_refreshes_stale_runtime_header_includes(tmp_path):
    old_phase = tmp_path / "old_phase"
    old_phase.mkdir()
    old_hook = old_phase / "firmfuzz_sink_hooks.h"
    old_env = old_phase / "firmfuzz_fixed_env.h"
    old_hook.write_text("", encoding="utf-8")
    old_env.write_text("", encoding="utf-8")
    source = tmp_path / "target.c"
    source.write_text(
        f'''#include "{old_hook}"
#include "{old_env}"

int sink_hook_system(const char *);
char *firmfuzz_getenv(const char *);

int target(void) {{
    char *v = firmfuzz_getenv("HTTP_ST");
    return sink_hook_system(v);
}}
''',
        encoding="utf-8",
    )
    driver = tmp_path / "driver.c"
    driver.write_text(
        '''#include <stdint.h>
#include <stddef.h>
void firmfuzz_set_current_input(const unsigned char *, size_t);
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    firmfuzz_set_current_input(Data, Size);
    return 0;
}
''',
        encoding="utf-8",
    )
    model = {
        "contract_id": "contract_stale_headers",
        "vulnerability_model": {
            "primary_class": "command_injection",
            "classes": ["command_injection"],
            "effective_sink": "system",
            "original_sink": "system",
        },
        "environment_variables": [{"name": "HTTP_ST", "default": "", "required": True}],
    }
    input_data = {
        "source_files": [str(source)],
        "fuzzer_driver": str(driver),
        "firmware_state_model": model,
        "selected_contract": {
            "contract_id": "contract_stale_headers",
            "sink": {"name": "system"},
        },
    }
    output = {"status": "success", "fuzzer_driver": str(driver)}
    phase_dir = tmp_path / "agent5_phase"

    output = pipeline_runner.enforce_sink_hooks_on_sources(output, input_data, phase_dir)
    output = pipeline_runner.enforce_fixed_buffer_env_shim(output, input_data, phase_dir)

    text = source.read_text(encoding="utf-8")
    assert str(phase_dir / "firmfuzz_hook_runtime" / "firmfuzz_sink_hooks.h") in text
    assert str(phase_dir / "firmfuzz_env_runtime" / "firmfuzz_fixed_env.h") in text
    assert str(old_hook) not in text
    assert str(old_env) not in text
    assert output["hook_enforcement_status"] == "success"
    assert output["env_shim_status"] == "success"


def _compile_hook_runtime_driver(tmp_path: Path, driver_source: str) -> Path:
    cc = shutil.which("cc")
    if not cc:
        return Path()
    (tmp_path / "firmfuzz_sink_hooks.h").write_text(pipeline_runner._hook_runtime_header(), encoding="utf-8")
    (tmp_path / "firmfuzz_sink_hooks.c").write_text(
        pipeline_runner._hook_runtime_source("contract_hook_signal"),
        encoding="utf-8",
    )
    (tmp_path / "driver.c").write_text(driver_source, encoding="utf-8")
    binary = tmp_path / "driver"
    subprocess.run(
        [cc, "-I", str(tmp_path), str(tmp_path / "firmfuzz_sink_hooks.c"), str(tmp_path / "driver.c"), "-o", str(binary)],
        check=True,
        capture_output=True,
        text=True,
    )
    return binary


def test_hook_runtime_signals_confirmed_command_injection(tmp_path):
    binary = _compile_hook_runtime_driver(
        tmp_path,
        '''#include "firmfuzz_sink_hooks.h"

int main(void) {
    const unsigned char input[] = "urn:schemas-upnp-org:service:WANIPConnection:1;echo FIRMFUZZ";
    firmfuzz_set_current_input(input, sizeof(input) - 1);
    sink_hook_system("/etc/scripts/upnp.sh urn:schemas-upnp-org:service:WANIPConnection:1;echo FIRMFUZZ");
    return 0;
}
''',
    )
    if not binary:
        return
    report = tmp_path / "sink_observation_report.json"
    env = os.environ.copy()
    env.update(
        {
            "FIRMFUZZ_SINK_REPORT": str(report),
            "FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK": "1",
        }
    )

    result = subprocess.run([str(binary)], env=env, capture_output=True, text=True)

    assert result.returncode != 0
    assert "FIRMFUZZ_VULN_SIGNAL" in result.stderr
    record = json.loads(report.read_text(encoding="utf-8").splitlines()[0])
    assert record["vulnerability_class"] == "command_injection"
    assert record["sink"] == "system"
    assert record["contains_fuzz_bytes"] is True
    assert record["vulnerability_confirmed"] is True
    assert record["vulnerability_signal"] is True
    assert record["signal_reason"] == "fuzz_controlled_command_metacharacter"
    assert record["shell_metacharacter_preservation"] is True


def test_hook_runtime_signals_short_env_value_command_injection(tmp_path):
    binary = _compile_hook_runtime_driver(
        tmp_path,
        '''#include "firmfuzz_sink_hooks.h"

int main(void) {
    const unsigned char input[] = "REQUEST_METHOD=POST\\0\\0EVENT=;id";
    firmfuzz_set_current_input(input, sizeof(input) - 1);
    sink_hook_system("event ;id > /dev/null");
    return 0;
}
''',
    )
    if not binary:
        return
    report = tmp_path / "sink_observation_report.json"
    env = os.environ.copy()
    env.update(
        {
            "FIRMFUZZ_SINK_REPORT": str(report),
            "FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK": "1",
        }
    )

    result = subprocess.run([str(binary)], env=env, capture_output=True, text=True)

    assert result.returncode != 0
    assert "FIRMFUZZ_VULN_SIGNAL" in result.stderr
    record = json.loads(report.read_text(encoding="utf-8").splitlines()[0])
    assert record["argument_sample"] == "event ;id > /dev/null"
    assert record["contains_fuzz_bytes"] is True
    assert record["vulnerability_confirmed"] is True
    assert record["vulnerability_signal"] is True


def test_hook_runtime_does_not_signal_fixed_or_non_dangerous_command(tmp_path):
    binary = _compile_hook_runtime_driver(
        tmp_path,
        '''#include "firmfuzz_sink_hooks.h"

int main(void) {
    const unsigned char input[] = "urn:schemas-upnp-org:service:WANIPConnection:1";
    firmfuzz_set_current_input(input, sizeof(input) - 1);
    sink_hook_system("/etc/init.d/fixed");
    sink_hook_system("service=urn:schemas-upnp-org:service:WANIPConnection:1");
    return 0;
}
''',
    )
    if not binary:
        return
    report = tmp_path / "sink_observation_report.json"
    env = os.environ.copy()
    env.update(
        {
            "FIRMFUZZ_SINK_REPORT": str(report),
            "FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK": "1",
        }
    )

    result = subprocess.run([str(binary)], env=env, capture_output=True, text=True)

    assert result.returncode == 0
    assert "FIRMFUZZ_VULN_SIGNAL" not in result.stderr
    records = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
    assert records[0]["contains_fuzz_bytes"] is False
    assert "vulnerability_signal" not in records[0]
    assert records[1]["contains_fuzz_bytes"] is True
    assert "vulnerability_signal" not in records[1]


def test_hook_runtime_signals_path_ssrf_format_and_config_classes(tmp_path):
    binary = _compile_hook_runtime_driver(
        tmp_path,
        '''#include "firmfuzz_sink_hooks.h"
#include <string.h>

int main(void) {
    const unsigned char input[] = "../etc/passwd http://127.0.0.1/admin user=%p owned_token";
    const char *url = "http://127.0.0.1/admin";
    firmfuzz_set_current_input(input, sizeof(input) - 1);
    sink_hook_open("/tmp/../etc/passwd", 0);
    sink_hook_sendto(0, url, strlen(url), 0, 0, 0);
    sink_hook_printf("user=%p");
    sink_hook_nvram_set("admin_password", "owned_token");
    return 0;
}
''',
    )
    if not binary:
        return
    report = tmp_path / "sink_observation_report.json"
    env = os.environ.copy()
    env.update(
        {
            "FIRMFUZZ_SINK_REPORT": str(report),
            "FIRMFUZZ_SIGNAL_ON_CONFIRMED_SINK": "0",
        }
    )

    result = subprocess.run([str(binary)], env=env, capture_output=True, text=True)

    assert result.returncode == 0
    assert result.stderr.count("FIRMFUZZ_VULN_SIGNAL") == 4
    records = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
    classes_by_sink = {record["sink"]: record for record in records}
    assert classes_by_sink["open"]["vulnerability_class"] == "path_traversal"
    assert classes_by_sink["open"]["vulnerability_signal"] is True
    assert classes_by_sink["sendto"]["vulnerability_class"] == "ssrf_network_side_effect"
    assert classes_by_sink["sendto"]["vulnerability_signal"] is True
    assert classes_by_sink["printf"]["vulnerability_class"] == "format_string"
    assert classes_by_sink["printf"]["vulnerability_signal"] is True
    assert classes_by_sink["nvram_set"]["vulnerability_class"] == "config_tampering"
    assert classes_by_sink["nvram_set"]["vulnerability_signal"] is True


def test_agent8_classifies_vulnerability_signal_as_confirmed_trigger(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        """#!/bin/sh
artifact_prefix=""
for arg in "$@"; do
  case "$arg" in
    -artifact_prefix=*) artifact_prefix="${arg#-artifact_prefix=}" ;;
  esac
done
mkdir -p "$artifact_prefix"
printf 'trigger' > "${artifact_prefix}crash-vuln"
printf '{"vulnerability_class":"command_injection","sink":"system","argument_sample":"x;id","sink_invoked":true,"contains_fuzz_bytes":true,"shell_metacharacter_preservation":true,"vulnerability_confirmed":true,"vulnerability_signal":true,"signal_reason":"fuzz_controlled_command_metacharacter"}\\n' >> "$FIRMFUZZ_SINK_REPORT"
echo 'FIRMFUZZ_VULN_SIGNAL class=command_injection sink=system reason=fuzz_controlled_command_metacharacter' >&2
exit 77
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"x;id")

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 1,
            "firmware_state_model": {
                "contract_id": "contract_signal",
                "primary_class": "command_injection",
                "classes": ["command_injection"],
            },
        },
        timeout_seconds=5,
    )

    assert ok is True
    assert output["status"] == "success"
    assert output["run_status"] == "vulnerability_found"
    assert output["failure_kind"] == "vulnerability_trigger"
    assert output["failure_subtype"] == "confirmed_non_memory_vulnerability"
    assert output["vulnerability_evidence_status"] == "confirmed"
    assert output["vulnerability_signal_detected"] is True
    assert output["vulnerability_signal_class"] == "command_injection"
    assert output["vulnerability_signal_sink"] == "system"
    assert output["trigger_artifacts"]


def test_agent8_cleans_stale_artifacts_and_matches_trigger_by_input_digest(tmp_path):
    trigger = b"x;id"
    other = b"asan-only"
    trigger_digest = f"{pipeline_runner._firmfuzz_input_digest(trigger):x}"
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        f"""#!/bin/sh
artifact_prefix=""
for arg in "$@"; do
  case "$arg" in
    -artifact_prefix=*) artifact_prefix="${{arg#-artifact_prefix=}}" ;;
  esac
done
mkdir -p "$artifact_prefix"
printf 'x;id' > "${{artifact_prefix}}crash-vuln"
printf 'asan-only' > "${{artifact_prefix}}crash-asan"
printf '{{"vulnerability_class":"command_injection","sink":"system","argument_sample":"x;id","sink_invoked":true,"contains_fuzz_bytes":true,"shell_metacharacter_preservation":true,"vulnerability_confirmed":true,"vulnerability_signal":true,"signal_reason":"fuzz_controlled_command_metacharacter","input_digest":"{trigger_digest}","observation_source":"runtime_hook"}}\\n' >> "$FIRMFUZZ_SINK_REPORT"
echo 'FIRMFUZZ_VULN_SIGNAL class=command_injection sink=system reason=fuzz_controlled_command_metacharacter' >&2
exit 77
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(trigger)
    output_dir = tmp_path / "out"
    crash_dir = output_dir / "crashes"
    crash_dir.mkdir(parents=True)
    stale = crash_dir / "crash-stale"
    stale.write_bytes(b"old")

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(output_dir),
            "max_total_time": 1,
            "firmware_state_model": {
                "contract_id": "contract_signal",
                "vulnerability_model": {
                    "primary_class": "command_injection",
                    "classes": ["command_injection"],
                },
            },
        },
        timeout_seconds=5,
    )

    assert ok is True
    assert output["run_status"] == "vulnerability_found"
    assert output["cleaned_fuzzer_artifacts"] == ["crash-stale"]
    assert not stale.exists()
    assert len(output["crash_artifacts"]) == 2
    assert output["trigger_artifacts"] == [str(crash_dir / "crash-vuln")]
    assert str(crash_dir / "crash-asan") in output["crash_artifacts"]


def test_agent8_cleans_stale_sink_observation_report_before_run(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        """#!/bin/sh
artifact_prefix=""
for arg in "$@"; do
  case "$arg" in
    -artifact_prefix=*) artifact_prefix="${arg#-artifact_prefix=}" ;;
  esac
done
mkdir -p "$artifact_prefix"
printf 'asan-only' > "${artifact_prefix}crash-asan"
echo 'SUMMARY: AddressSanitizer: heap-use-after-free' >&2
exit 1
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")
    output_dir = tmp_path / "out"
    output_dir.mkdir()
    stale_report = output_dir / "sink_observation_report.json"
    stale_report.write_text(
        '{"vulnerability_class":"command_injection","sink":"system","contains_fuzz_bytes":true,'
        '"vulnerability_confirmed":true,"vulnerability_signal":true,'
        '"input_digest":"deadbeef","observation_source":"runtime_hook"}\n',
        encoding="utf-8",
    )

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(output_dir),
            "max_total_time": 1,
            "firmware_state_model": {
                "contract_id": "contract_signal",
                "vulnerability_model": {
                    "primary_class": "command_injection",
                    "classes": ["command_injection"],
                },
            },
        },
        timeout_seconds=5,
    )

    assert ok is False
    assert output["cleaned_sink_observation_report"] is True
    assert output["run_status"] != "vulnerability_found"
    assert output["vulnerability_signal_detected"] is False
    assert output["failure_kind"] != "vulnerability_trigger"
    assert output["trigger_artifacts"] == []


def test_agent8_prioritizes_valid_poc_seed_corpus_for_non_memory_campaign(tmp_path):
    trigger = b"EVENT=;id"
    trigger_digest = f"{pipeline_runner._firmfuzz_input_digest(trigger):x}"
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        f"""#!/bin/sh
seed_arg="$1"
artifact_prefix=""
for arg in "$@"; do
  case "$arg" in
    -artifact_prefix=*) artifact_prefix="${{arg#-artifact_prefix=}}" ;;
  esac
done
mkdir -p "$artifact_prefix"
if [ -f "$seed_arg/seed_poc.bin" ]; then
  printf 'EVENT=;id' > "${{artifact_prefix}}crash-vuln"
  printf '{{"vulnerability_class":"command_injection","sink":"system","argument_sample":"event ;id > /dev/null","sink_invoked":true,"contains_fuzz_bytes":true,"shell_metacharacter_preservation":true,"vulnerability_confirmed":true,"vulnerability_signal":true,"signal_reason":"fuzz_controlled_command_metacharacter","input_digest":"{trigger_digest}","observation_source":"runtime_hook"}}\\n' >> "$FIRMFUZZ_SINK_REPORT"
  echo 'FIRMFUZZ_VULN_SIGNAL class=command_injection sink=system reason=fuzz_controlled_command_metacharacter' >&2
  exit 77
fi
printf 'asan-only' > "${{artifact_prefix}}crash-asan"
echo 'SUMMARY: AddressSanitizer: heap-use-after-free' >&2
exit 1
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed_baseline.bin").write_bytes(b"asan-only")
    (seed_dir / "seed_poc.bin").write_bytes(trigger)
    (seed_dir / "seed_manifest.json").write_text(
        json.dumps(
            {
                "seed_records": [
                    {"file": "seed_baseline.bin", "kind": "baseline"},
                    {
                        "file": "seed_poc.bin",
                        "kind": "llm_poc_likely",
                        "framing_status": "valid",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 1,
            "firmware_state_model": {
                "contract_id": "contract_signal",
                "vulnerability_model": {
                    "primary_class": "command_injection",
                    "classes": ["command_injection"],
                },
            },
        },
        timeout_seconds=5,
    )

    assert ok is True
    assert output["run_status"] == "vulnerability_found"
    assert output["priority_seed_corpus"]["enabled"] is True
    assert output["priority_seed_corpus"]["selected_seed_files"] == ["seed_poc.bin"]
    assert output["task_results"][0]["command"][1].endswith("agent8_priority_seeds")
    assert output["trigger_artifacts"] == [str(tmp_path / "out" / "crashes" / "crash-vuln")]


def test_fuzzer_runner_uses_libfuzzer_reported_runtime_for_completion(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        """#!/bin/sh
echo 'Done 418536965 runs in 43201 second(s)' >&2
exit 0
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 43200,
        },
        timeout_seconds=43260,
    )

    assert ok is True
    assert output["fuzzer_reported_seconds"] == 43201
    assert output["runtime_evidence_seconds"] == 43201
    assert output["completed_expected_runtime"] is True


def test_fuzzer_runner_escapes_non_utf8_process_output(tmp_path):
    binary = tmp_path / "fake_fuzzer.py"
    binary.write_text(
        """#!/usr/bin/env python3
import sys

sys.stdout.buffer.write(b"stdout-invalid:\\xff\\n")
sys.stderr.buffer.write(b"stderr-invalid:\\xfe\\nDone 1 runs in 1 second(s)\\n")
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")
    output_dir = tmp_path / "out"

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(output_dir),
            "max_total_time": 1,
        },
        timeout_seconds=5,
    )

    report = json.loads((output_dir / "crash_report.json").read_text(encoding="utf-8"))
    assert ok is True
    assert output["run_status"] == "completed"
    assert output["fuzzer_reported_seconds"] == 1
    assert "stdout-invalid:\\xff" in report["stdout_tail"]
    assert "stderr-invalid:\\xfe" in report["stderr_tail"]


def test_fuzzer_runner_classifies_setenv_oom_as_harness_artifact(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        """#!/bin/sh
prefix=""
for arg in "$@"; do case "$arg" in -artifact_prefix=*) prefix="${arg#*=}";; esac; done
printf x > "${prefix}oom-test"
echo 'SUMMARY: libFuzzer: out-of-memory' >&2
echo '#0 setenv' >&2
echo '#1 tsearch' >&2
echo '#2 firmfuzz_setup_env' >&2
exit 71
""",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")

    ok, output, _ = run_agent8_fuzzer_runner(
        {"binary_path": str(binary), "seed_dir": str(seed_dir), "output_dir": str(tmp_path / "out"), "max_total_time": 1},
        timeout_seconds=5,
    )

    report = json.loads((tmp_path / "out" / "crash_report.json").read_text())
    assert ok is False
    assert output["run_status"] == "harness_artifact"
    assert output["failure_kind"] == "harness_resource_artifact"
    assert output["diagnostic_confidence"] == "high"
    assert output["oom_artifacts"]
    assert not output["crash_artifacts"]
    assert report["artifact_summary"]["oom_count"] == 1
    assert "fixed-buffer" in output["error"]


def test_fuzzer_runner_classifies_unbounded_env_parser_crash_as_harness_artifact(tmp_path, monkeypatch):
    binary = tmp_path / "fuzzer"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"%p%p%p%p")

    def fake_run(cmd, capture_output, text, encoding, errors, timeout, env):
        artifact_prefix = next(arg for arg in cmd if arg.startswith("-artifact_prefix=")).split("=", 1)[1]
        Path(artifact_prefix).mkdir(parents=True, exist_ok=True)
        (Path(artifact_prefix) / "crash-parser").write_bytes(b"%p%p%p%p")
        stderr = """ERROR: AddressSanitizer: heap-buffer-overflow
#0 strlen
#1 parse_env_block
#2 LLVMFuzzerTestOneInput
SUMMARY: AddressSanitizer: heap-buffer-overflow in strlen
"""
        return subprocess.CompletedProcess(cmd, 77, stdout="", stderr=stderr)

    monkeypatch.setattr("pipeline_runner.subprocess.run", fake_run)

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 10,
            "continue_on_crash": True,
        },
        timeout_seconds=20,
    )

    report = json.loads((tmp_path / "out" / "crash_report.json").read_text())
    assert ok is False
    assert output["run_status"] == "harness_artifact"
    assert output["failure_kind"] == "harness_artifact"
    assert output["failure_subtype"] == "unbounded_fuzz_input_parser"
    assert output["diagnostic_confidence"] == "high"
    assert report["failure_kind"] == "harness_artifact"


def test_fuzzer_runner_classifies_reconstruction_cleanup_crash_as_suspected_artifact(tmp_path, monkeypatch):
    binary = tmp_path / "fuzzer"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"\x00" * 8)

    def fake_run(cmd, capture_output, text, encoding, errors, timeout, env):
        artifact_prefix = next(arg for arg in cmd if arg.startswith("-artifact_prefix=")).split("=", 1)[1]
        Path(artifact_prefix).mkdir(parents=True, exist_ok=True)
        (Path(artifact_prefix) / "crash-cleanup").write_bytes(b"\x00" * 8)
        stderr = """ERROR: AddressSanitizer: SEGV
#0 free
#1 sobj_del
#2 cgibin_main
#3 LLVMFuzzerTestOneInput
SUMMARY: AddressSanitizer: SEGV in free
MS: 0 ; base unit: 0000000000000000
"""
        return subprocess.CompletedProcess(cmd, 77, stdout="", stderr=stderr)

    monkeypatch.setattr("pipeline_runner.subprocess.run", fake_run)

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 10,
            "continue_on_crash": True,
        },
        timeout_seconds=20,
    )

    report = json.loads((tmp_path / "out" / "crash_report.json").read_text())
    assert ok is False
    assert output["run_status"] == "harness_artifact"
    assert output["failure_kind"] == "reconstruction_artifact_suspected"
    assert output["failure_subtype"] == "generated_cleanup_or_stub_lifecycle"
    assert output["artifact_detected"] is True
    assert output["artifact_origin"] == "initial_corpus"
    assert report["campaign_status"] == "aborted"
    assert report["vulnerability_evidence_status"] == "not_applicable"


def test_fixed_env_shim_rewrites_persistent_setenv_without_heap_growth(tmp_path):
    cc = shutil.which("cc")
    if not cc:
        return
    source = tmp_path / "target.c"
    driver = tmp_path / "target_fuzzer.c"
    source.write_text(
        """#include <stdlib.h>
int target(void) { const char *value = getenv("QUERY_STRING"); return value && value[0] == 'X' ? 0 : 1; }
""",
        encoding="utf-8",
    )
    driver.write_text(
        """#include <stdlib.h>
#include <stddef.h>
int target(void);
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
  setenv("QUERY_STRING", size ? "X" : "", 1);
  return target();
}
int main(void) { for (int i = 0; i < 100000; ++i) LLVMFuzzerTestOneInput((const unsigned char *)"X", 1); return 0; }
""",
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {
        "source_files": [str(source)],
        "firmware_state_model": {"environment_variables": [{"name": "QUERY_STRING", "default": ""}]},
    }

    pipeline_runner.enforce_fixed_buffer_env_shim(output, input_data, tmp_path / "phase_05")
    report = json.loads(Path(output["env_shim_report"]).read_text())
    runtime = Path(output["hook_runtime_sources"][0])
    binary = tmp_path / "driver"
    subprocess.run([cc, str(runtime), str(source), str(driver), "-o", str(binary)], check=True, capture_output=True, text=True)
    subprocess.run([str(binary)], check=True, capture_output=True, text=True)

    assert pipeline_runner._count_c_calls(driver.read_text(), ["setenv", "unsetenv", "putenv"]) == 0
    assert "firmfuzz_getenv" in source.read_text()
    assert report["strategy"] == "fixed_buffer_getenv_shim"
    assert report["hot_loop_setenv_count"] == 0


def test_fixed_env_shim_rejects_private_env_table_and_unbounded_parser(tmp_path):
    source = tmp_path / "target.c"
    driver = tmp_path / "target_fuzzer.c"
    source.write_text(
        """#include <stdlib.h>
int target(void) { return getenv("QUERY_STRING") ? 0 : 1; }
""",
        encoding="utf-8",
    )
    driver.write_text(
        """#include <stddef.h>
#include <string.h>
#define ENV_TABLE_MAX 32
static const char *firmfuzz_envp[ENV_TABLE_MAX];
static char firmfuzz_env_buf[4096];
static void firmfuzz_env_set(const char *key, const char *value) { (void)key; (void)value; }
static size_t parse_env_block(const unsigned char *data, size_t size) {
  const char *pair = (const char *)data;
  size_t plen = strlen(pair);
  return plen < size ? plen : size;
}
int target(void);
int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
  firmfuzz_env_set("QUERY_STRING", "X");
  parse_env_block(Data, Size);
  return target();
}
""",
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {
        "source_files": [str(source)],
        "firmware_state_model": {"environment_variables": [{"name": "QUERY_STRING", "default": ""}]},
    }

    pipeline_runner.enforce_fixed_buffer_env_shim(output, input_data, tmp_path / "phase_05")
    report = json.loads(Path(output["env_shim_report"]).read_text())

    assert output["status"] == "failed"
    assert output["env_shim_status"] == "failed"
    assert report["private_env_table_detected"] is True
    assert "firmfuzz_envp" in report["private_env_table_markers"]
    assert report["bounded_parser_check"] == "failed"
    assert "strlen" in report["unbounded_env_parser_calls"]


def test_fixed_env_shim_does_not_flag_non_env_parser_string_scans(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        #include <stddef.h>
        #include <string.h>
        #include <stdlib.h>
        static int cgibin_parse_request(void) {
          char *buf = (char *)malloc(16);
          char *pair = buf;
          char *eq = strchr(pair, '=');
          size_t len = eq ? strlen(eq + 1) : 0;
          free(buf);
          return (int)len;
        }
        static size_t parse_env_block(const unsigned char *Data, size_t Size) {
          size_t offset = 0;
          const unsigned char *nul = memchr(Data + offset, '\\0', Size - offset);
          if (!nul) return 0;
          size_t entry_len = (size_t)(nul - (Data + offset));
          if (entry_len == 0) return offset + 1;
          const unsigned char *eq = memchr(Data + offset, '=', entry_len);
          (void)eq;
          return offset + entry_len + 1;
        }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          parse_env_block(Data, Size);
          return cgibin_parse_request();
        }
        """,
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {"firmware_state_model": {"environment_variables": [{"name": "QUERY_STRING", "default": ""}]}}

    pipeline_runner.enforce_fixed_buffer_env_shim(output, input_data, tmp_path / "phase_05")
    report = json.loads(Path(output["env_shim_report"]).read_text())

    assert output["env_shim_status"] == "success"
    assert report["bounded_parser_check"] == "passed"
    assert report["unbounded_env_parser_calls"] == []


def test_agent5_filesystem_sandbox_enforcement_adds_state_only_fixture_runtime(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        #include <stddef.h>
        int target(void);
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          (void)Data;
          (void)Size;
          return target();
        }
        """,
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {
        "firmware_state_model": {
            "filesystem_fixtures": [
                {
                    "firmware_path": "/var/session/<id>",
                    "role": "authentication_state",
                    "state_class": "mutable_fixture",
                    "sandbox_root": "rw",
                    "fuzzable": False,
                    "fuzz_source": False,
                }
            ],
            "path_remaps": [{"firmware_prefix": "/var/session"}],
        }
    }

    pipeline_runner.enforce_filesystem_sandbox_on_driver(output, input_data, tmp_path / "phase_05")
    report = json.loads(Path(output["filesystem_sandbox_report"]).read_text())
    result = run_harness_gate(output, input_data)
    text = driver.read_text(encoding="utf-8")

    assert output["filesystem_sandbox_status"] == "success"
    assert report["fixture_policy"] == "state_only_unless_runtime_override_evidence"
    assert report["has_worker_writable_root"] is True
    assert report["has_shared_readonly_root"] is True
    assert report["has_mode_sensitive_file_remap"] is True
    assert "firmfuzz_fs_init_sandbox();" in text
    assert "FIRMFUZZ_FS_RW_BASE" in text
    assert "FIRMFUZZ_FS_RO_BASE" in text
    assert "fs_mode_is_write" in text
    assert result["status"] == "pass"


def test_agent5_filesystem_sandbox_enforcement_skips_when_no_filesystem_state(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) { (void)Data; (void)Size; return 0; }\n",
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {"firmware_state_model": {"filesystem_fixtures": [], "path_remaps": []}}

    pipeline_runner.enforce_filesystem_sandbox_on_driver(output, input_data, tmp_path / "phase_05")

    assert output["filesystem_sandbox_status"] == "not_required"
    assert "firmfuzz_fs_init_sandbox" not in driver.read_text(encoding="utf-8")


def test_fixed_env_shim_allows_single_runtime_env_state(tmp_path):
    cc = shutil.which("cc")
    if not cc:
        return
    source = tmp_path / "target.c"
    driver = tmp_path / "target_fuzzer.c"
    source.write_text(
        """#include <stdlib.h>
#include <string.h>
int target(void) { const char *value = getenv("QUERY_STRING"); return value && strcmp(value, "X") == 0 ? 0 : 1; }
""",
        encoding="utf-8",
    )
    driver.write_text(
        """#include <stddef.h>
int target(void);
int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
  (void)Data;
  firmfuzz_setenv("QUERY_STRING", Size ? "X" : "", 1);
  return target();
}
int main(void) { return LLVMFuzzerTestOneInput((const unsigned char *)"A", 1); }
""",
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {
        "source_files": [str(source)],
        "firmware_state_model": {"environment_variables": [{"name": "QUERY_STRING", "default": ""}]},
    }

    pipeline_runner.enforce_fixed_buffer_env_shim(output, input_data, tmp_path / "phase_05")
    report = json.loads(Path(output["env_shim_report"]).read_text())
    runtime = Path(output["hook_runtime_sources"][0])
    binary = tmp_path / "driver"
    subprocess.run([cc, str(runtime), str(source), str(driver), "-o", str(binary)], check=True, capture_output=True, text=True)
    subprocess.run([str(binary)], check=True, capture_output=True, text=True)

    assert output["env_shim_status"] == "success"
    assert report["driver_uses_fixed_shim_api"] is True
    assert report["private_env_table_detected"] is False
    assert report["bounded_parser_check"] == "passed"


def test_bounded_env_parser_handles_non_nul_fuzz_bytes(tmp_path):
    cc = shutil.which("cc")
    if not cc:
        return
    source = tmp_path / "target.c"
    driver = tmp_path / "target_fuzzer.c"
    source.write_text(
        """#include <stdlib.h>
#include <string.h>
int target(void) { const char *value = getenv("QUERY_STRING"); return value && strcmp(value, "X") == 0 ? 0 : 1; }
""",
        encoding="utf-8",
    )
    driver.write_text(
        """#include <stddef.h>
#include <string.h>
int target(void);
static size_t parse_env_block(const unsigned char *Data, size_t Size) {
  size_t offset = 0;
  while (offset < Size) {
    const unsigned char *start = Data + offset;
    const unsigned char *nul = memchr(start, '\\0', Size - offset);
    if (!nul) break;
    size_t len = (size_t)(nul - start);
    if (len == 0) { offset++; break; }
    const unsigned char *eq = memchr(start, '=', len);
    if (eq && eq > start) {
      char key[64];
      char value[64];
      size_t klen = (size_t)(eq - start);
      size_t vlen = len - klen - 1;
      if (klen < sizeof(key) && vlen < sizeof(value)) {
        memcpy(key, start, klen);
        key[klen] = '\\0';
        memcpy(value, eq + 1, vlen);
        value[vlen] = '\\0';
        firmfuzz_setenv(key, value, 1);
      }
    }
    offset += len + 1;
  }
  return offset;
}
int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
  firmfuzz_env_reset_case();
  parse_env_block(Data, Size);
  return target();
}
int main(void) {
  const unsigned char no_nul[] = {0x25, 0x70, 0x25, 0x70, 0xff};
  const unsigned char valid[] = "QUERY_STRING=X\\0\\0";
  LLVMFuzzerTestOneInput(no_nul, sizeof(no_nul));
  return LLVMFuzzerTestOneInput(valid, sizeof(valid) - 1);
}
""",
        encoding="utf-8",
    )
    output = {"status": "success", "fuzzer_driver": str(driver)}
    input_data = {
        "source_files": [str(source)],
        "firmware_state_model": {"environment_variables": [{"name": "QUERY_STRING", "default": ""}]},
    }

    pipeline_runner.enforce_fixed_buffer_env_shim(output, input_data, tmp_path / "phase_05")
    report = json.loads(Path(output["env_shim_report"]).read_text())
    runtime = Path(output["hook_runtime_sources"][0])
    binary = tmp_path / "driver"
    subprocess.run([cc, "-fsanitize=address", str(runtime), str(source), str(driver), "-o", str(binary)], check=True, capture_output=True, text=True)
    subprocess.run([str(binary)], check=True, capture_output=True, text=True, env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})

    assert output["env_shim_status"] == "success"
    assert report["bounded_parser_check"] == "passed"


def test_fuzzer_runner_rejects_early_crash_exit(tmp_path, monkeypatch):
    binary = tmp_path / "fuzzer"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(b"A")

    def fake_run(cmd, capture_output, text, encoding, errors, timeout, env):
        assert encoding == "utf-8"
        assert errors == "backslashreplace"
        artifact_prefix = next(arg for arg in cmd if arg.startswith("-artifact_prefix=")).split("=", 1)[1]
        Path(artifact_prefix).mkdir(parents=True, exist_ok=True)
        (Path(artifact_prefix) / "crash-test").write_bytes(b"boom")
        return subprocess.CompletedProcess(cmd, 77, stdout="", stderr="seed crash")

    monkeypatch.setattr("pipeline_runner.subprocess.run", fake_run)

    ok, output, _ = run_agent8_fuzzer_runner(
        {
            "binary_path": str(binary),
            "seed_dir": str(seed_dir),
            "output_dir": str(tmp_path / "out"),
            "max_total_time": 43200,
            "continue_on_crash": True,
        },
        timeout_seconds=43260,
    )

    assert ok is False
    assert output["status"] == "failed"
    assert output["run_status"] == "early_crash_exit"
    assert output["completed_expected_runtime"] is False


def test_campaign_selection_prefers_agent35_recommended_contract():
    high_slice, high_contract = _rankable_slice(
        "http_entry", "system", ["http_entry", "system"], receiver="http"
    )
    llm_slice, llm_contract = _rankable_slice(
        "socket_entry", "open", ["socket_entry", "open"], receiver="unknown", category="file_access"
    )
    llm_contract["vulnerability_likelihood"] = {
        "rank": 1,
        "score": 91,
        "label": "high",
        "recommended_for_reconstruction": True,
    }

    selected = select_campaign_contracts(
        [high_slice, llm_slice], [high_contract, llm_contract], max_contracts=1
    )

    assert selected[0]["contract_id"] == llm_contract["contract_id"]
    assert selected[0]["selection_strategy"] == "agent35_likelihood"
    assert selected[0]["selection_rank"] == 1


def test_campaign_top_k_preserves_entry_coverage_after_likelihood_ranking():
    s1, c1 = _rankable_slice("entry_a", "system", ["entry_a", "system"], receiver="http")
    s2, c2 = _rankable_slice(
        "entry_a", "open", ["entry_a", "parse_path", "open"], receiver="http", category="file_access"
    )
    s3, c3 = _rankable_slice(
        "entry_b", "malloc", ["entry_b", "malloc"], receiver="http", category="allocation"
    )
    for rank, contract in enumerate((c1, c2), start=1):
        contract["vulnerability_likelihood"] = {
            "rank": rank,
            "score": 95 - rank,
            "label": "high",
            "recommended_for_reconstruction": True,
        }

    selected = select_campaign_contracts([s1, s2, s3], [c1, c2, c3], max_contracts=2)

    assert {item["entry"] for item in selected} == {"entry_a", "entry_b"}
    assert all(item["budget_selection_stage"] == "entry_coverage" for item in selected)


def test_campaign_resume_reuses_valid_prerequisites_and_rewinds_missing_artifacts(tmp_path):
    slice_item, contract = _rankable_slice("http_entry", "system", ["http_entry", "system"], receiver="http")
    ranked = select_campaign_contracts([slice_item], [contract], max_contracts=1)[0]
    parent_state = {
        "output_dir": str(tmp_path),
        "completed_phases": [1, 2],
        "failed_phases": [],
        "agent_outputs": {},
        "semantic_contracts": [contract],
    }
    target_dir = tmp_path / "contracts" / ranked["contract_id"]
    target_dir.mkdir(parents=True)
    target_state_path = target_dir / "pipeline_state.json"
    source = target_dir / "reconstructed.c"
    source.write_text("int f(void) { return 0; }\n", encoding="utf-8")
    target_state = build_campaign_target_state(parent_state, ranked, target_dir)
    target_state["completed_phases"].extend([3, 4])
    target_state["agent_outputs"]["agent4_decompiler"] = {
        "success": True,
        "output": {"source_files": [str(source)]},
    }
    target_state["agent_outputs"]["agent45_state_modeler"] = {
        "success": True,
        "output": {"firmware_state_model": {"contract_id": contract["contract_id"]}},
    }
    target_state_path.write_text(json.dumps(target_state), encoding="utf-8")

    resumed, effective_start = load_or_initialize_campaign_target(
        parent_state, load_pipeline_config(), ranked, target_dir, target_state_path, requested_start_phase=5
    )

    assert effective_start == 5
    assert "agent4_decompiler" in resumed["agent_outputs"]
    assert "agent45_state_modeler" in resumed["agent_outputs"]

    source.unlink()
    target_state_path.write_text(json.dumps(target_state), encoding="utf-8")
    rewound, effective_start = load_or_initialize_campaign_target(
        parent_state, load_pipeline_config(), ranked, target_dir, target_state_path, requested_start_phase=5
    )

    assert effective_start == 3
    assert "agent4_decompiler" not in rewound["agent_outputs"]
    assert "agent45_state_modeler" not in rewound["agent_outputs"]


def test_campaign_gate_warns_for_rejected_evidence_after_valid_execution(tmp_path):
    runtime_report = tmp_path / "state_runtime_report.json"
    crash_report = tmp_path / "crash_report.json"
    runtime_report.write_text("{}", encoding="utf-8")
    crash_report.write_text("{}", encoding="utf-8")

    result = run_campaign_gate(
        {
            "status": "success",
            "run_status": "completed",
            "state_runtime_report": str(runtime_report),
            "crash_report": str(crash_report),
            "vulnerability_evidence": {
                "evidence_status": "rejected",
                "artifact_rejection_reason": "host-side adapter crash",
            },
        },
        {"semantic_contracts": [{"contract_id": "contract_one"}]},
    )

    assert result["status"] == "warn"
    assert result["evidence"]["vulnerability_evidence_status"] == "rejected"


def test_campaign_gate_passes_confirmed_vulnerability_signal(tmp_path):
    runtime_report = tmp_path / "state_runtime_report.json"
    crash_report = tmp_path / "crash_report.json"
    runtime_report.write_text("{}", encoding="utf-8")
    crash_report.write_text("{}", encoding="utf-8")

    result = run_campaign_gate(
        {
            "status": "success",
            "run_status": "vulnerability_found",
            "state_runtime_report": str(runtime_report),
            "crash_report": str(crash_report),
            "failure_kind": "vulnerability_trigger",
            "vulnerability_evidence_status": "confirmed",
            "vulnerability_signal_detected": True,
            "vulnerability_signal_class": "command_injection",
            "vulnerability_signal_sink": "system",
        },
        {"semantic_contracts": [{"contract_id": "contract_one"}]},
    )

    assert result["status"] == "pass"
    assert result["reasons"] == []
    assert result["evidence"]["run_status"] == "vulnerability_found"
    assert result["evidence"]["vulnerability_evidence_status"] == "confirmed"


def test_agent6_compile_fidelity_does_not_overwrite_reconstruction_fidelity():
    contract = build_semantic_contract(_slice())
    contract.setdefault("quality", {})["fidelity"] = "real_with_dependency_stubs"
    state = {"semantic_contracts": [contract]}

    sync_contract_quality_from_output(
        state,
        {
            "selected_contract_id": contract["contract_id"],
            "compile_fidelity": "full",
            "campaign_eligible": True,
            "source_to_sink_complete": True,
            "reconstruction_fidelity": {"status": "pass"},
        },
        gate_status="compiled",
    )

    quality = state["semantic_contracts"][0]["quality"]
    assert quality["fidelity"] == "real_with_dependency_stubs"
    assert quality["compile_fidelity"] == "full"
    assert quality["campaign_eligible"] is True
    assert quality["gate_status"] == "compiled"


def test_successful_reconstruction_clears_stale_failure_reasons(tmp_path):
    source = tmp_path / "cgibin_main.c"
    source.write_text("int cgibin_main(void) { return 0; }\n", encoding="utf-8")
    contract = build_semantic_contract(_slice())
    contract["quality"] = {
        "fidelity": "semantic_gap_target",
        "campaign_eligible": False,
        "source_to_sink_complete": False,
        "reasons": [
            "LLM semantic analyst risk flag: no_metacharacter_sanitization_visible_before_system_call",
            "Reconstruction fidelity violations: missing_required_label_block:LABEL_13",
            "Reconstruction fidelity gate failed.",
            "Reconstruction fidelity is semantic_gap_target.",
            "Source-to-sink contract is incomplete.",
        ],
    }
    state = {"semantic_contracts": [contract]}
    output = {
        "status": "success",
        "source_files": [str(source)],
        "selected_contract_id": contract["contract_id"],
    }
    _attach_llm_validation(output, status="pass", fidelity="real_with_dependency_stubs")
    output["agent4_combined_validation"] = {
        **output["agent4_combined_validation"],
        "status": "pass",
        "blocking_findings": [],
    }

    run_reconstruction_gate(state, output)
    update_contracts_from_reconstruction(state, output)

    reasons = state["semantic_contracts"][0]["quality"]["reasons"]
    assert reasons == ["LLM semantic analyst risk flag: no_metacharacter_sanitization_visible_before_system_call"]
    assert state["semantic_contracts"][0]["quality"]["fidelity"] == "real_with_dependency_stubs"


def test_runtime_evidence_rejects_explicit_host_side_artifact():
    evidence = _build_vulnerability_evidence(
        {
            "contract_id": "contract_one",
            "vulnerability_model": {
                "primary_class": "memory_corruption",
                "required_observations": ["sanitizer_or_libfuzzer_crash"],
            },
        },
        [
            {
                "sanitizer_or_libfuzzer_crash": True,
                "host_side_artifact": True,
                "artifact_rejection_reason": "crash stack terminates in fuzzer adapter",
            }
        ],
        ["crash-001"],
        "crash_found",
    )

    assert evidence["evidence_status"] == "rejected"
    assert evidence["artifact_rejection_reason"] == "crash stack terminates in fuzzer adapter"


def test_campaign_phase_seven_runs_seed_generation_before_fuzzing(tmp_path, monkeypatch):
    slice_item, contract = _rankable_slice("http_entry", "system", ["http_entry", "system"], receiver="http")
    ranked = select_campaign_contracts([slice_item], [contract], max_contracts=1)[0]
    target_state = build_campaign_target_state(
        {"output_dir": str(tmp_path), "completed_phases": [1, 2], "agent_outputs": {}}, ranked, tmp_path
    )
    runtime_report = tmp_path / "state_runtime_report.json"
    crash_report = tmp_path / "crash_report.json"
    runtime_report.write_text("{}", encoding="utf-8")
    crash_report.write_text("{}", encoding="utf-8")
    call_order = []

    def fake_execute_agent(agent_id, **_kwargs):
        call_order.append(agent_id)
        if agent_id == "agent7_seed_generator":
            return True, {"status": "success", "seed_dir": str(tmp_path / "seeds"), "seed_files": []}, ""
        return True, {
            "status": "success",
            "run_status": "completed",
            "state_runtime_report": str(runtime_report),
            "crash_report": str(crash_report),
            "vulnerability_evidence": {"evidence_status": "rejected"},
        }, ""

    monkeypatch.setattr(pipeline_runner, "execute_agent", fake_execute_agent)
    status = run_campaign_target_phases(
        target_state,
        load_pipeline_config(),
        tmp_path,
        tmp_path / "pipeline_state.json",
        start_phase=7,
        agent_timeout=1,
        verbose=False,
    )

    assert status == "completed"
    assert call_order == ["agent7_seed_generator", "agent8_fuzzer_runner"]
    assert target_state["campaign_phase_status"]["7"] == "completed"


def test_campaign_target_summary_uses_general_vulnerability_evidence(tmp_path):
    target_state = {
        "campaign_target": {"contract_id": "contract_path", "sink": "open", "category": "file_access"},
        "output_dir": str(tmp_path),
        "agent_outputs": {
            "agent6_compiler": {
                "success": True,
                "output": {"compilation_status": "success", "campaign_eligible": True},
            },
            "agent8_fuzzer_runner": {
                "success": True,
                "output": {
                    "run_status": "completed",
                    "sink_observation_report": str(tmp_path / "sink_observation_report.json"),
                    "vulnerability_evidence": {
                        "primary_class": "path_traversal",
                        "classes": ["path_traversal"],
                        "evidence_status": "candidate",
                        "observations": [{"sink": "open", "path_sample": "../../etc/passwd"}],
                        "observation_summary": {"total_count": 1},
                        "missing_requirements": [],
                    },
                },
            },
        },
    }

    result = summarize_campaign_target(target_state, tmp_path / "pipeline_state.json", "completed")

    assert result["primary_vulnerability_class"] == "path_traversal"
    assert result["vulnerability_classes"] == ["path_traversal"]
    assert result["vulnerability_evidence_status"] == "candidate"
    assert result["vulnerability_candidate"] is True
    assert result["sink_observed"] is True
    assert result["sink_hit"] is True
    assert "injection_found" not in result


def test_campaign_target_summary_treats_vulnerability_found_as_fuzz_completed(tmp_path):
    target_state = {
        "campaign_target": {"contract_id": "contract_cmd", "sink": "system", "category": "execution"},
        "output_dir": str(tmp_path),
        "agent_outputs": {
            "agent6_compiler": {
                "success": True,
                "output": {"compilation_status": "success", "campaign_eligible": True},
            },
            "agent8_fuzzer_runner": {
                "success": True,
                "output": {
                    "run_status": "vulnerability_found",
                    "sink_observation_report": str(tmp_path / "sink_observation_report.json"),
                    "vulnerability_evidence": {
                        "primary_class": "command_injection",
                        "classes": ["command_injection"],
                        "evidence_status": "confirmed",
                        "observations": [{"sink": "system", "argument_sample": "event ;id > /dev/null"}],
                        "observation_summary": {"total_count": 1},
                        "missing_requirements": [],
                    },
                },
            },
        },
    }

    result = summarize_campaign_target(target_state, tmp_path / "pipeline_state.json", "completed")

    assert result["fuzz_completed"] is True
    assert result["vulnerability_confirmed"] is True
    assert result["vulnerability_evidence_status"] == "confirmed"
    assert result["sink_observed"] is True


def test_campaign_summary_aggregates_by_vulnerability_class_without_injection_field():
    targets = [
        {
            "execution_completed": True,
            "vulnerability_classes": ["command_injection"],
            "vulnerability_evidence_status": "candidate",
            "crash_found": False,
            "sink_observed": True,
        },
        {
            "execution_completed": True,
            "vulnerability_classes": ["ssrf_network_side_effect"],
            "vulnerability_evidence_status": "confirmed",
            "crash_found": False,
            "sink_observed": True,
        },
        {
            "execution_completed": True,
            "vulnerability_classes": ["memory_corruption"],
            "vulnerability_evidence_status": "candidate",
            "crash_found": True,
            "sink_observed": False,
        },
        {
            "execution_completed": False,
            "vulnerability_classes": ["path_traversal"],
            "vulnerability_evidence_status": "rejected",
            "crash_found": False,
            "sink_observed": False,
        },
    ]

    summary = summarize_campaigns(targets)

    assert "injection_found" not in summary
    assert summary["sink_hit"] == 2
    assert summary["evidence_candidates"] == 2
    assert summary["evidence_confirmed"] == 1
    assert summary["by_vulnerability_class"]["command_injection"]["candidate"] == 1
    assert summary["by_vulnerability_class"]["ssrf_network_side_effect"]["confirmed"] == 1
    assert summary["by_vulnerability_class"]["memory_corruption"]["crash_found"] == 1
    assert summary["by_vulnerability_class"]["path_traversal"]["rejected"] == 1


def test_parent_campaign_summary_marks_partial_target_execution_conservatively():
    targets = [
        {"completed_phases": [3, 4, 5, 6, 7], "campaign_phase_status": {str(p): "completed" for p in range(3, 8)}},
        {"completed_phases": [3], "campaign_phase_status": {"3": "completed", "4": "rejected"}},
    ]
    phase_summary = summarize_campaign_phases(targets)
    parent_state = {"completed_phases": [1, 2], "failed_phases": []}
    update_parent_campaign_phase_status(parent_state, phase_summary)

    assert phase_summary["3"]["all_targets_completed"] is True
    assert phase_summary["4"]["rejected"] == 1
    assert parent_state["completed_phases"] == [1, 2, 3]
    assert parent_state["failed_phases"] == [4, 5, 6, 7]


def test_state_model_remaps_format_wrapper_to_command_injection(tmp_path):
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        """
        int lxmldbc_system(const char *format, ...) {
          char buf[1024];
          va_list ap;
          va_start(ap, format);
          vsnprintf(buf, sizeof(buf), format, ap);
          va_end(ap);
          return system(buf);
        }
        int ssdpcgi_main(void) {
          char *remote_addr = getenv("REMOTE_ADDR");
          return lxmldbc_system("%s %s", "/etc/scripts/upnp/M-SEARCH.sh", remote_addr);
        }
        """,
        encoding="utf-8",
    )
    contract = {
        "contract_id": "contract_format_wrapper",
        "entry": {"name": "ssdpcgi_main"},
        "sink": {
            "name": "vsnprintf",
            "category": "format_string",
            "vulnerability_classes": ["format_string", "memory_corruption"],
        },
        "call_path": ["ssdpcgi_main", "lxmldbc_system", "vsnprintf"],
        "semantic_obligations": [
            {"function": "ssdpcgi_main", "obligation": "preserve"},
            {"function": "lxmldbc_system", "obligation": "preserve"},
        ],
        "input_channel": {"kind": "http_like_environment", "delivery": ["envp"]},
    }

    ok, output, _ = run_agent45_state_modeler(
        {
            "source_files": [str(source)],
            "entry_function": "ssdpcgi_main",
            "output_dir": str(tmp_path / "out"),
            "selected_contract": contract,
            "semantic_contracts": [contract],
        },
        tmp_path / "phase_04",
    )

    assert ok is True
    model = json.loads(Path(output["firmware_state_model_path"]).read_text())
    assert model["vulnerability_model"]["primary_class"] == "command_injection"
    assert model["vulnerability_model"]["effective_sink"] == "system"
    assert model["vulnerability_model"]["original_sink"] == "vsnprintf"
    assert model["vulnerability_model"]["sink_chain"] == ["vsnprintf", "system"]
    assert model["vulnerability_model"]["original_classes"] == ["format_string", "memory_corruption"]
    assert model["sink_observation"][0]["sink"] == "system"
    assert model["sink_observation"][0]["original_sink"] == "vsnprintf"


def test_agent5_hook_enforcement_uses_effective_system_sink(tmp_path):
    source = tmp_path / "target.c"
    source.write_text(
        """
        int lxmldbc_system(const char *s) {
          return system(s);
        }
        """,
        encoding="utf-8",
    )
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        "int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) { return 0; }\n",
        encoding="utf-8",
    )

    output = pipeline_runner.enforce_sink_hooks_on_sources(
        {"status": "success", "fuzzer_driver": str(driver)},
        {
            "source_files": [str(source)],
            "selected_contract": {"contract_id": "c", "sink": {"name": "vsnprintf"}},
            "firmware_state_model": {
                "contract_id": "c",
                "vulnerability_model": {
                    "classes": ["command_injection"],
                    "primary_class": "command_injection",
                    "effective_sink": "system",
                    "original_sink": "vsnprintf",
                },
                "sink_observation": [{"sink": "system", "vulnerability_class": "command_injection"}],
            },
        },
        tmp_path / "phase_05",
    )

    report = json.loads(Path(output["hook_rewrite_report"]).read_text())
    assert output["hook_enforcement_status"] == "success"
    assert report["required_replacements"]["system"] == "sink_hook_system"
    assert report["effective_sink"] == "system"
    assert report["original_sink"] == "vsnprintf"
    assert report["direct_sink_calls_remaining"] == []
    assert "sink_hook_system(s)" in source.read_text(encoding="utf-8")


def test_agent6_normalization_blocks_debug_only_semantic_gap():
    output = pipeline_runner._normalize_agent6_output(
        {
            "status": "success",
            "compilation_status": "success",
            "compile_accuracy_status": "debug_only_semantic_gap",
            "campaign_eligible": True,
            "semantic_gap": False,
        },
        {"hook_enforcement_status": "failed"},
    )

    assert output["campaign_eligible"] is False
    assert output["semantic_gap"] is True
    assert output["campaign_block_reason"] == "hook_enforcement_failed,debug_only_semantic_gap"


def test_agent6_normalization_blocks_non_success_hook_status_for_hard_hook(tmp_path):
    report = tmp_path / "hook_rewrite_report.json"
    report.write_text(
        json.dumps({"required_replacements": {"system": "sink_hook_system"}, "effective_sink": "system"}),
        encoding="utf-8",
    )
    output = pipeline_runner._normalize_agent6_output(
        {
            "status": "success",
            "compilation_status": "success",
            "compile_accuracy_status": "accurate",
            "campaign_eligible": True,
            "semantic_gap": False,
        },
        {"hook_enforcement_status": "skipped_no_sources", "hook_rewrite_report": str(report)},
    )

    assert output["campaign_eligible"] is False
    assert output["semantic_gap"] is True
    assert output["campaign_block_reason"] == "hook_enforcement_failed"


def test_agent6_runtime_smoke_check_passes_clean_binary(tmp_path):
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)

    report = pipeline_runner._run_agent6_runtime_smoke_check(
        {"status": "success", "binary_path": str(binary)},
        {"fuzzer_driver": str(tmp_path / "target_fuzzer.c"), "source_files": []},
        tmp_path / "agent6",
    )

    assert report["status"] == "pass"
    assert report["returncode"] == 0
    assert Path(report["report_path"]).exists()


def test_compilation_gate_fails_runtime_smoke_crash_and_assigns_owner(tmp_path):
    source = tmp_path / "servicecgi_main.c"
    source.write_text("int servicecgi_main(void) { return 0; }\n", encoding="utf-8")
    binary = tmp_path / "fake_fuzzer.sh"
    binary.write_text(
        "#!/bin/sh\n"
        "echo 'ERROR: AddressSanitizer: global-buffer-overflow' >&2\n"
        "echo '    #0 0x1 in servicecgi_main servicecgi_main.c:118' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)

    output = {
        "status": "success",
        "compilation_status": "success",
        "compile_accuracy_status": "accurate",
        "binary_path": str(binary),
        "campaign_eligible": True,
        "semantic_gap": False,
        "reconstruction_fidelity": {"status": "pass", "violations": []},
    }
    smoke = pipeline_runner._run_agent6_runtime_smoke_check(
        output,
        {"fuzzer_driver": str(tmp_path / "target_fuzzer.c"), "source_files": [str(source)]},
        tmp_path / "agent6",
    )
    output["runtime_smoke_check"] = smoke
    if smoke["status"] == "failed":
        output["compile_accuracy_status"] = "debug_only_semantic_gap"
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        output["campaign_block_reason"] = "runtime_smoke_failed"
        output["required_upstream_agent"] = smoke["owner_agent"]

    gate = run_compilation_gate(output, {"semantic_contracts": []})

    assert smoke["status"] == "failed"
    assert smoke["owner_agent"] == "agent4_decompiler"
    assert gate["status"] == "fail"
    assert any(item["code"] == "runtime_smoke_failed" for item in gate["blocking_findings"])


def test_phase6_artifacts_do_not_reuse_debug_only_binary(tmp_path):
    binary = tmp_path / "fuzzer"
    binary.write_text("binary", encoding="utf-8")
    target_state = {
        "completed_phases": [6],
        "agent_outputs": {
            "agent6_compiler": {
                "success": True,
                "output": {
                    "compilation_status": "success",
                    "compile_accuracy_status": "debug_only_semantic_gap",
                    "campaign_eligible": True,
                    "binary_path": str(binary),
                },
            }
        },
    }

    assert pipeline_runner._campaign_phase_artifacts_valid(target_state, 6) is False


def test_env_block_seed_parser_requires_double_nul_terminator():
    env, stdin_data, terminated = pipeline_runner._parse_env_block_seed(b"A=1\x00B=2\x00\x00stdin")

    assert terminated is True
    assert env == {"A": b"1", "B": b"2"}
    assert stdin_data == b"stdin"


def test_env_block_runtime_parser_rejects_first_nul_boundary():
    driver_text = """
    static size_t parse_env_block(const unsigned char *data, size_t size) {
      const unsigned char *term = memchr(data, '\\0', size);
      size_t env_end = term ? (size_t)(term - data) : size;
      return term ? (size_t)(term - data + 1) : size;
    }
    """

    result = pipeline_runner._env_block_parser_compatibility(driver_text)

    assert result["compatible"] is False
    assert result["reason"] == "first_nul_terminates_env_block"


def test_env_block_runtime_parser_rejects_direct_first_nul_return():
    driver_text = """
    static size_t parse_env_block(const unsigned char *data, size_t size) {
      const unsigned char *term = memchr(data, '\\0', size);
      return term ? (size_t)(term - data + 1) : size;
    }
    """

    result = pipeline_runner._env_block_parser_compatibility(driver_text)

    assert result["compatible"] is False
    assert result["reason"] == "first_nul_terminates_env_block"


def test_env_block_runtime_parser_rejects_empty_entry_offset_plus_two():
    driver_text = """
    static size_t parse_env_block(const unsigned char *Data, size_t Size) {
      size_t offset = 0;
      while (offset < Size) {
        const unsigned char *nul = memchr(Data + offset, '\\0', Size - offset);
        if (!nul) break;
        size_t entry_len = (size_t)(nul - (Data + offset));
        if (entry_len == 0) {
          offset += 2;
          break;
        }
        offset += entry_len + 1;
      }
      return offset;
    }
    """

    result = pipeline_runner._env_block_parser_compatibility(driver_text)

    assert result["compatible"] is False
    assert result["reason"] == "double_nul_terminator_skips_first_stdin_byte"


def test_harness_gate_rejects_pointer_global_struct_sentinel_storage(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        struct http_param { struct http_param *next; struct http_param *prev; char *name; void *value; };
        extern void *off_433120;
        static void sentinel_init(void) {
          struct http_param *s = (struct http_param *)&off_433120;
          off_433120 = (void *)&off_433120;
          s->prev = s;
          s->name = 0;
          s->value = 0;
        }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          (void)Data; (void)Size;
          sentinel_init();
          return 0;
        }
        """,
        encoding="utf-8",
    )

    result = run_harness_gate(
        {"status": "success", "fuzzer_driver": str(driver)},
        {"firmware_state_model": {"input_channels": [{"kind": "stdin", "fuzz_source": True}]}, "semantic_contracts": []},
    )

    assert result["status"] == "fail"
    findings = result["evidence"]["runtime_state_safety"]["pointer_global_sentinel_storage_abuse"]
    assert findings
    assert findings[0]["global"] == "off_433120"
    assert any(item["code"] == "pointer_global_sentinel_storage_abuse" for item in result["blocking_findings"])


def test_harness_gate_allows_real_struct_sentinel_storage(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        struct http_param { struct http_param *next; struct http_param *prev; char *name; void *value; };
        static struct http_param off_433120;
        static void sentinel_init(void) {
          struct http_param *s = &off_433120;
          s->next = s;
          s->prev = s;
          s->name = 0;
          s->value = 0;
        }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          (void)Data; (void)Size;
          sentinel_init();
          return 0;
        }
        """,
        encoding="utf-8",
    )

    result = run_harness_gate(
        {"status": "success", "fuzzer_driver": str(driver)},
        {"firmware_state_model": {"input_channels": [{"kind": "stdin", "fuzz_source": True}]}, "semantic_contracts": []},
    )

    assert result["status"] == "pass"
    assert result["evidence"]["runtime_state_safety"]["pointer_global_sentinel_storage_abuse"] == []


def test_harness_gate_rejects_static_sink_observation(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        void init_report(void) { getenv("FIRMFUZZ_SINK_REPORT"); }
        int sink_hook_system(const char *cmd) { return 0; }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          FILE *sf = fopen(getenv("FIRMFUZZ_SINK_REPORT"), "a");
          if (sf) fputs("{\\"vulnerability_class\\":\\"command_injection\\",\\"sink\\":\\"system\\",\\"testcase_sha1\\":\\"\\"}\\n", sf);
          return 0;
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "target.c"
    source.write_text("int target(void) { return sink_hook_system(\"x\"); }\n", encoding="utf-8")
    report = tmp_path / "hook_rewrite_report.json"
    report.write_text(
        json.dumps(
            {
                "status": "success",
                "rewritten_call_count": 1,
                "rewritten_sink_calls": [{"file": str(source), "line": 1, "original_sink": "system"}],
                "missing_required_rewrites": [],
                "direct_sink_calls_remaining": [],
            }
        ),
        encoding="utf-8",
    )

    result = run_harness_gate(
        {
            "status": "success",
            "fuzzer_driver": str(driver),
            "source_files": [str(source)],
            "hook_rewrite_report": str(report),
        },
        {
            "firmware_state_model": {
                "vulnerability_model": {"primary_class": "command_injection", "classes": ["command_injection"]},
                "sink_observation": [{"sink": "system", "vulnerability_class": "command_injection"}],
            },
            "semantic_contracts": [],
        },
    )

    assert result["status"] == "fail"
    assert result["evidence"]["vulnerability_hooks"]["static_sink_observations"]


def test_harness_gate_rejects_static_sink_observation_with_fixed_argument_sample(tmp_path):
    driver = tmp_path / "target_fuzzer.c"
    driver.write_text(
        """
        void init_report(void) { getenv("FIRMFUZZ_SINK_REPORT"); }
        int sink_hook_system(const char *cmd) { return 0; }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          FILE *sf = fopen(getenv("FIRMFUZZ_SINK_REPORT"), "a");
          if (sf) fputs("{\\"vulnerability_class\\":\\"command_injection\\",\\"sink\\":\\"system\\",\\"argument_sample\\":\\"x;id\\"}\\n", sf);
          return 0;
        }
        """,
        encoding="utf-8",
    )
    source = tmp_path / "target.c"
    source.write_text("int target(void) { return sink_hook_system(\"x\"); }\n", encoding="utf-8")
    report = tmp_path / "hook_rewrite_report.json"
    report.write_text(
        json.dumps(
            {
                "status": "success",
                "rewritten_call_count": 1,
                "rewritten_sink_calls": [{"file": str(source), "line": 1, "original_sink": "system"}],
                "missing_required_rewrites": [],
                "direct_sink_calls_remaining": [],
            }
        ),
        encoding="utf-8",
    )

    result = run_harness_gate(
        {
            "status": "success",
            "fuzzer_driver": str(driver),
            "source_files": [str(source)],
            "hook_rewrite_report": str(report),
        },
        {
            "firmware_state_model": {
                "vulnerability_model": {"primary_class": "command_injection", "classes": ["command_injection"]},
                "sink_observation": [{"sink": "system", "vulnerability_class": "command_injection"}],
            },
            "semantic_contracts": [],
        },
    )

    assert result["status"] == "fail"
    assert result["evidence"]["vulnerability_hooks"]["static_sink_observations"]


def test_static_sink_observations_do_not_satisfy_vulnerability_evidence():
    evidence = _build_vulnerability_evidence(
        {
            "contract_id": "c",
            "vulnerability_model": {
                "primary_class": "command_injection",
                "classes": ["command_injection"],
                "required_observations": ["execution_sink_argument"],
            },
        },
        [{"vulnerability_class": "command_injection", "sink": "system", "testcase_sha1": ""}],
        [],
        "completed",
    )

    assert evidence["evidence_status"] == "rejected"
    assert evidence["ignored_observation_count"] == 1


def test_fixed_argument_sample_without_runtime_correlation_is_not_trusted():
    evidence = _build_vulnerability_evidence(
        {
            "contract_id": "c",
            "vulnerability_model": {
                "primary_class": "command_injection",
                "classes": ["command_injection"],
                "required_observations": ["execution_sink_argument"],
            },
        },
        [{"vulnerability_class": "command_injection", "sink": "system", "argument_sample": "x;id"}],
        [],
        "completed",
    )

    assert evidence["evidence_status"] == "rejected"
    assert evidence["ignored_observation_count"] == 1
