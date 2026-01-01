import json
import time
from pathlib import Path

import pipeline_runner


def _agent7_input(tmp_path):
    return {
        "output_dir": str(tmp_path),
        "entry_function": "soapcgi_main",
        "source_files": [],
        "semantic_contracts": [
            {
                "contract_id": "contract_seed_test",
                "entry": {"name": "soapcgi_main"},
                "sink": {
                    "name": "system",
                    "vulnerability_classes": ["command_injection"],
                },
                "call_path": ["soapcgi_main", "build_command", "system"],
                "input_channel": {"kind": "environment", "delivery": ["envp"]},
                "vulnerability_likelihood": {
                    "positive_evidence": ["HTTP_SOAPACTION reaches system"],
                },
            }
        ],
        "selected_contract": {
            "contract_id": "contract_seed_test",
            "entry": {"name": "soapcgi_main"},
            "sink": {
                "name": "system",
                "vulnerability_classes": ["command_injection"],
            },
            "call_path": ["soapcgi_main", "build_command", "system"],
            "input_channel": {"kind": "environment", "delivery": ["envp"]},
            "input_dependency_hypothesis": {
                "chain": ["HTTP_SOAPACTION", "build_command", "system"],
                "transformations": ["shell command concatenation"],
                "sink_argument_expression": "cmd = prefix + HTTP_SOAPACTION",
                "confidence": "high",
            },
            "vulnerability_likelihood": {
                "positive_evidence": ["HTTP_SOAPACTION reaches system"],
            },
        },
        "harness_seed_abi": {
            "version": 1,
            "layout_kind": "env_block_then_stdin",
            "segments": [
                {"name": "env_block", "kind": "env_block", "order": 0},
                {"name": "stdin", "kind": "stdin", "order": 1},
            ],
            "bindings": [
                {
                    "source": "HTTP_SOAPACTION",
                    "channel": "environment",
                    "segment": "env_block",
                    "key": "HTTP_SOAPACTION",
                    "aliases": ["HTTP_SOAPACTION", "SOAPACTION"],
                }
            ],
            "parser_rules": {"file_fixtures_policy": "firmware_state_model_only"},
            "evidence": {"test": True},
        },
        "firmware_state_model": {},
    }


def test_agent7_llm_input_is_logical_and_excludes_full_abi(tmp_path):
    agent_input = _agent7_input(tmp_path)
    agent_input["firmware_state_model"] = {
        "vulnerability_model": {
            "classes": ["command_injection"],
            "primary_class": "command_injection",
            "effective_sink": "system",
            "original_sink": "vsnprintf",
            "sink_chain": ["vsnprintf", "system"],
        },
        "sink_observation": [{"sink": "system", "bug_condition": "metacharacter reaches command"}],
        "environment_variables": [
            {"name": "HTTP_SOAPACTION", "default": ""},
            {"name": "REMOTE_ADDR", "default": "127.0.0.1"},
        ],
        "filesystem_fixtures": [
            {
                "firmware_path": "/etc/config/app",
                "role": "config",
                "state_class": "immutable_fixture",
                "sandbox_root": "ro",
                "fuzzable": True,
            }
        ],
    }

    llm_input = pipeline_runner._agent7_llm_input(agent_input)

    assert set(llm_input) == {
        "input_view_version",
        "contract_id",
        "vulnerability_target",
        "controllable_inputs",
        "path_semantics",
        "state_preconditions",
        "seed_strategy",
        "positive_evidence",
    }
    assert "harness_seed_abi" not in llm_input
    assert llm_input["vulnerability_target"]["effective_sink"] == "system"
    assert llm_input["controllable_inputs"][0]["channel_id"] == "HTTP_SOAPACTION"
    assert all("file" not in item["channel_id"].lower() for item in llm_input["controllable_inputs"])
    assert llm_input["state_preconditions"]["required_fixtures"][0]["firmware_path"] == "/etc/config/app"
    assert llm_input["state_preconditions"]["not_fuzz_controlled"]


def test_agent7_llm_input_adds_targeted_windows_when_semantics_incomplete(tmp_path):
    source = tmp_path / "target.c"
    source.write_text(
        "char *x = getenv(\"HTTP_ST\");\n"
        "if (x) snprintf(cmd, sizeof(cmd), \"echo %s\", x);\n"
        "system(cmd);\n",
        encoding="utf-8",
    )
    agent_input = _agent7_input(tmp_path)
    agent_input["source_files"] = [str(source)]
    agent_input["selected_contract"]["input_dependency_hypothesis"] = {"confidence": "low"}

    llm_input = pipeline_runner._agent7_llm_input(agent_input)

    assert "evidence_windows" in llm_input
    assert llm_input["evidence_windows"][0]["file"] == str(source)
    assert "getenv" in llm_input["evidence_windows"][0]["text"]


def test_agent7_writes_evidence_backed_poc_seed_and_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "command_separator_probe",
                    "encoding": "utf-8",
                    "data": "marker;echo FIRMFUZZ_MARKER;#",
                    "input_channel": "HTTP_SOAPACTION",
                    "target_sink": "system",
                    "target_argument": 0,
                    "poc_likelihood": "likely",
                    "evidence": ["HTTP_SOAPACTION reaches system"],
                    "rationale": "Probe the command argument with a controlled marker.",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert output["baseline_seed_count"] == 9
    assert output["poc_seed_count"] == 1
    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    poc_records = [r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"]
    assert len(poc_records) == 1
    assert poc_records[0]["contract_id"] == "contract_seed_test"
    assert poc_records[0]["input_channel"] == "HTTP_SOAPACTION"
    assert poc_records[0]["validation_status"] == "candidate_only"
    assert poc_records[0]["framing_status"] == "reframed"
    payload = (tmp_path / "seeds" / poc_records[0]["file"]).read_bytes()
    assert payload == b"HTTP_SOAPACTION=marker;echo FIRMFUZZ_MARKER;#\x00\x00"


def test_agent7_cleans_managed_stale_seed_artifacts_before_generation(tmp_path, monkeypatch):
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    stale_seed = seed_dir / "seed_99_old.bin"
    stale_seed.write_bytes(b"stale")
    stale_manifest = seed_dir / "seed_manifest.json"
    stale_manifest.write_text('{"old": true}', encoding="utf-8")
    unrelated = seed_dir / "manual_note.txt"
    unrelated.write_text("keep", encoding="utf-8")
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: ([], "success", ""),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert not stale_seed.exists()
    assert unrelated.exists()
    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert manifest["cleaned_seed_artifact_count"] == 2
    assert set(manifest["cleaned_seed_artifacts"]) == {"seed_99_old.bin", "seed_manifest.json"}
    assert output["cleaned_seed_artifact_count"] == 2
    assert set(output["cleaned_seed_artifacts"]) == {"seed_99_old.bin", "seed_manifest.json"}
    assert {p.name for p in seed_dir.glob("seed_*.bin")} == {
        Path(record["file"]).name for record in manifest["seed_records"]
    }


def test_agent7_rejects_invalid_duplicate_and_oversized_poc_suggestions(tmp_path, monkeypatch):
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "duplicate_one",
                    "encoding": "utf-8",
                    "data": "marker",
                    "input_channel": "HTTP_SOAPACTION",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                },
                {
                    "kind": "duplicate_two",
                    "encoding": "utf-8",
                    "data": "marker",
                    "input_channel": "HTTP_SOAPACTION",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                },
                {"kind": "bad", "encoding": "base64", "data": "not-base64", "poc_likelihood": "likely"},
                {"kind": "large", "encoding": "utf-8", "data": "A" * 5000, "poc_likelihood": "likely"},
                {"kind": "unlikely", "encoding": "utf-8", "data": "marker", "poc_likelihood": "unlikely"},
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert output["poc_seed_count"] == 1
    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert manifest["rejected_suggestions"]
    assert len([r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"]) == 1


def test_agent7_llm_failure_keeps_baseline_seeds(tmp_path, monkeypatch):
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: ([], "failed", "Claude unavailable"),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert output["baseline_seed_count"] == 9
    assert output["poc_seed_count"] == 0
    assert output["llm_analysis_status"] == "failed"
    assert len(output["seed_files"]) == 9


def test_agent7_timeout_is_degraded_and_keeps_deterministic_baseline(tmp_path, monkeypatch):
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: ([], "timeout", "Agent timed out after 590s"),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert ok is True
    assert output["status"] == "success"
    assert output["degraded"] is True
    assert output["fallback_used"] == "deterministic_baseline"
    assert output["llm_analysis_status"] == "timeout"
    assert output["agent7_total_budget_seconds"] == 600
    assert output["agent7_llm_budget_seconds"] == 600
    assert output["agent7_llm_parallelized"] is True
    assert manifest["baseline_seed_count"] == 9
    assert manifest["agent7_llm_parallelized"] is True


def test_agent7_llm_uses_independent_budget_when_stage_remaining_is_low(tmp_path, monkeypatch):
    captured = {}

    def fake_llm(config, input_data, phase_dir, timeout_seconds, verbose):
        captured["timeout_seconds"] = timeout_seconds
        return [], "success", ""

    monotonic_values = iter([1000.0, 1550.0])
    monkeypatch.setattr(pipeline_runner.time, "monotonic", lambda: next(monotonic_values, 1550.0))
    monkeypatch.setattr(pipeline_runner, "_run_agent7_llm_seed_analysis", fake_llm)

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert ok is True
    assert captured["timeout_seconds"] == 600
    assert output["agent7_remaining_budget_seconds"] == 40
    assert output["agent7_llm_budget_seconds"] == 600
    assert output["agent7_llm_parallelized"] is True
    assert manifest["agent7_remaining_budget_seconds"] == 40


def test_agent7_llm_budget_config_override_controls_timeout(tmp_path, monkeypatch):
    captured = {}
    real_config_int = pipeline_runner._config_int

    def fake_config_int(section, key, default):
        if section == "PIPELINE" and key == "AGENT7_LLM_BUDGET_SECONDS":
            return 30
        return real_config_int(section, key, default)

    def fake_llm(config, input_data, phase_dir, timeout_seconds, verbose):
        captured["timeout_seconds"] = timeout_seconds
        return [], "success", ""

    monkeypatch.setattr(pipeline_runner, "_config_int", fake_config_int)
    monkeypatch.setattr(pipeline_runner, "_run_agent7_llm_seed_analysis", fake_llm)

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert captured["timeout_seconds"] == 30
    assert output["agent7_llm_budget_seconds"] == 30


def test_agent7_llm_budget_below_min_skips_llm(tmp_path, monkeypatch):
    calls = []
    real_config_int = pipeline_runner._config_int

    def fake_config_int(section, key, default):
        if section == "PIPELINE" and key == "AGENT7_LLM_BUDGET_SECONDS":
            return 5
        if section == "PIPELINE" and key == "AGENT7_MIN_LLM_BUDGET_SECONDS":
            return 20
        return real_config_int(section, key, default)

    def fake_llm(*args, **kwargs):
        calls.append(args)
        return [], "success", ""

    monkeypatch.setattr(pipeline_runner, "_config_int", fake_config_int)
    monkeypatch.setattr(pipeline_runner, "_run_agent7_llm_seed_analysis", fake_llm)

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert calls == []
    assert output["llm_analysis_status"] == "skipped_insufficient_budget"
    assert output["agent7_llm_budget_seconds"] == 5
    assert output["degraded"] is True


def test_agent7_llm_starts_before_slow_deterministic_seed_work(tmp_path, monkeypatch):
    events = []

    def fake_llm(config, input_data, phase_dir, timeout_seconds, verbose):
        events.append(("llm_start", time.monotonic()))
        time.sleep(0.02)
        return [], "success", ""

    original_resolve = pipeline_runner.resolve_firmware_state_model

    def slow_resolve(*args, **kwargs):
        events.append(("deterministic_state_start", time.monotonic()))
        time.sleep(0.05)
        return original_resolve(*args, **kwargs)

    monkeypatch.setattr(pipeline_runner, "_run_agent7_llm_seed_analysis", fake_llm)
    monkeypatch.setattr(pipeline_runner, "resolve_firmware_state_model", slow_resolve)

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        _agent7_input(tmp_path),
        tmp_path / "phase_07",
        10,
    )

    assert ok is True
    assert output["agent7_llm_parallelized"] is True
    names = [name for name, _ in events]
    assert "llm_start" in names
    assert "deterministic_state_start" in names
    assert names.index("llm_start") < names.index("deterministic_state_start")


def test_agent7_reframes_raw_http_header_for_env_block_seed(tmp_path, monkeypatch):
    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"]["bindings"] = [
        {
            "source": "HTTP_ST",
            "channel": "environment",
            "segment": "env_block",
            "key": "HTTP_ST",
            "aliases": ["HTTP_ST", "ST"],
        }
    ]
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "ST_header_semicolon_injection",
                    "encoding": "utf-8",
                    "data": (
                        "M-SEARCH * HTTP/1.1\r\n"
                        "HOST: 239.255.255.250:1900\r\n"
                        "ST: urn:schemas-upnp-org:service:WANIPConn:1;echo FIRMFUZZ>/tmp/pwn\r\n\r\n"
                    ),
                    "input_channel": "network_packet",
                    "target_sink": "system",
                    "target_argument": 0,
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    poc_records = [r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"]
    assert ok is True
    assert output["poc_seed_count"] == 1
    assert poc_records[0]["framing_status"] == "reframed"
    assert poc_records[0]["preflight_summary"]["parsed_env_keys"] == ["HTTP_ST"]
    payload = (tmp_path / "seeds" / poc_records[0]["file"]).read_bytes()
    assert payload.startswith(b"HTTP_ST=urn:schemas-upnp-org:service:WANIPConn:1;echo FIRMFUZZ>/tmp/pwn\x00\x00")


def test_agent7_stdin_only_keeps_raw_payload(tmp_path, monkeypatch):
    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"] = {
        "version": 1,
        "layout_kind": "stdin_only",
        "segments": [{"name": "stdin", "kind": "stdin", "order": 0}],
        "bindings": [{"source": "stdin", "channel": "stdin", "segment": "stdin", "aliases": ["stdin"]}],
        "parser_rules": {"file_fixtures_policy": "firmware_state_model_only"},
    }
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "raw_http",
                    "encoding": "utf-8",
                    "data": "GET /foo HTTP/1.1\r\nHost: example\r\n\r\n",
                    "input_channel": "stdin",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    poc_record = [r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"][0]
    payload = (tmp_path / "seeds" / poc_record["file"]).read_bytes()
    assert ok is True
    assert output["poc_seed_count"] == 1
    assert poc_record["framing_status"] == "valid"
    assert payload == b"GET /foo HTTP/1.1\r\nHost: example\r\n\r\n"


def test_agent7_channel_values_encode_mixed_env_and_stdin(tmp_path, monkeypatch):
    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"]["bindings"].append(
        {"source": "stdin", "channel": "stdin", "segment": "stdin", "aliases": ["stdin", "body"]}
    )
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "mixed",
                    "channel_values": [
                        {"channel": "HTTP_SOAPACTION", "encoding": "utf-8", "value": "urn:x;id"},
                        {"channel": "stdin", "encoding": "utf-8", "value": "body=1"},
                    ],
                    "input_channel": "HTTP_SOAPACTION",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    poc_record = [r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"][0]
    payload = (tmp_path / "seeds" / poc_record["file"]).read_bytes()
    assert ok is True
    assert output["poc_seed_count"] == 1
    assert payload == b"HTTP_SOAPACTION=urn:x;id\x00\x00body=1"
    assert poc_record["preflight_summary"]["stdin_length"] == len(b"body=1")


def test_agent7_path_guard_fixups_make_env_poc_sink_reachable(tmp_path, monkeypatch):
    source = tmp_path / "ssdpcgi_main.c"
    source.write_text(
        '''
        char *firmfuzz_getenv(const char *);
        int lxmldbc_system(char *, ...);
        int ssdpcgi_main(int argc) {
          char *v2 = firmfuzz_getenv("HTTP_ST");
          char *v3 = firmfuzz_getenv("REMOTE_ADDR");
          if (!strncmp(v2, "ssdp:all", 8))
            return lxmldbc_system("%s ssdpall %s &", v2, v3);
          if (!strncmp(v2, "urn:", 4) && strstr(v2, ":service:"))
            return lxmldbc_system("%s services %s &", v2, v3);
          return 0;
        }
        ''',
        encoding="utf-8",
    )
    agent_input = _agent7_input(tmp_path)
    agent_input["source_files"] = [str(source)]
    agent_input["harness_seed_abi"]["bindings"] = [
        {
            "source": "HTTP_ST",
            "channel": "environment",
            "segment": "env_block",
            "key": "HTTP_ST",
            "aliases": ["HTTP_ST", "ST"],
        },
        {
            "source": "REMOTE_ADDR",
            "channel": "environment",
            "segment": "env_block",
            "key": "REMOTE_ADDR",
            "aliases": ["REMOTE_ADDR"],
        },
    ]
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "bad_http_st_guard",
                    "channel_values": [
                        {"channel_id": "HTTP_ST", "encoding": "utf-8", "value": "M-SEARCH;echo PWNED"}
                    ],
                    "input_channel": "HTTP_ST",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                },
                {
                    "kind": "missing_http_st_guard",
                    "channel_values": [
                        {"channel_id": "REMOTE_ADDR", "encoding": "utf-8", "value": "1.2.3.4|id"}
                    ],
                    "input_channel": "REMOTE_ADDR",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                },
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    poc_records = [r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"]
    assert ok is True
    assert output["poc_seed_count"] == 2
    assert manifest["path_guard_seed_constraints"]["env_defaults"]["HTTP_ST"]["default_value"] == "ssdp:all"

    first_payload = (tmp_path / "seeds" / poc_records[0]["file"]).read_bytes()
    first_env, _, first_term = pipeline_runner._parse_env_block_seed(first_payload)
    assert first_term is True
    assert first_env["HTTP_ST"] == b"ssdp:all;echo PWNED"
    assert poc_records[0]["path_guard_fixups"][0]["action"] == "rewrote_unsatisfied_path_guard"

    second_payload = (tmp_path / "seeds" / poc_records[1]["file"]).read_bytes()
    second_env, _, second_term = pipeline_runner._parse_env_block_seed(second_payload)
    assert second_term is True
    assert second_env["HTTP_ST"] == b"ssdp:all"
    assert second_env["REMOTE_ADDR"] == b"1.2.3.4|id"
    assert poc_records[1]["path_guard_fixups"][0]["action"] == "added_required_path_guard"


def test_agent7_rejects_file_fixture_channel_values(tmp_path, monkeypatch):
    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"]["bindings"].append(
        {
            "source": "/etc/config/app",
            "channel": "file_fixture",
            "segment": "file_fixture",
            "aliases": ["config_file"],
        }
    )
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "bad_file_fixture",
                    "channel_values": [
                        {"channel_id": "config_file", "encoding": "utf-8", "value": "admin=1"}
                    ],
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert ok is True
    assert output["poc_seed_count"] == 0
    assert manifest["rejected_suggestions"][0]["reason"] == "state_only_channel"


def test_agent7_rejects_oversized_logical_channel_value(tmp_path, monkeypatch):
    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"]["bindings"][0]["max_length"] = 4
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "too_large_channel",
                    "channel_values": [
                        {"channel_id": "HTTP_SOAPACTION", "encoding": "utf-8", "value": "A" * 16}
                    ],
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert ok is True
    assert output["poc_seed_count"] == 0
    assert manifest["rejected_suggestions"][0]["reason"] == "channel_value_too_large"


def test_harness_seed_abi_excludes_file_fixtures_from_state_model(tmp_path):
    driver = tmp_path / "entry_fuzzer.c"
    driver.write_text(
        """
        #include <stddef.h>
        int firmfuzz_setenv(const char *, const char *, int);
        static size_t parse_env_block(const unsigned char *Data, size_t Size) {
          firmfuzz_setenv("HTTP_ST", "x", 1);
          return Size;
        }
        int LLVMFuzzerTestOneInput(const unsigned char *Data, size_t Size) {
          parse_env_block(Data, Size);
          return 0;
        }
        """,
        encoding="utf-8",
    )

    abi = pipeline_runner.infer_harness_seed_abi(
        {"fuzzer_driver": str(driver)},
        {
            "firmware_state_model": {
                "environment_variables": [{"name": "HTTP_ST"}],
                "filesystem_fixtures": [{"firmware_path": "/etc/config/app", "fuzzable": True}],
            }
        },
        tmp_path,
    )

    assert abi["layout_kind"] == "env_block_then_stdin"
    assert all(segment["kind"] != "file_fixture" for segment in abi["segments"])
    assert abi["evidence"]["filesystem_fixtures_in_state_model"] == 1
    assert abi["evidence"]["filesystem_fixtures_excluded_from_seed_abi"] is True


def test_harness_seed_abi_detects_custom_named_env_block_parser(tmp_path):
    driver = tmp_path / "entry_fuzzer.c"
    driver.write_text(
        """
        #include <stdint.h>
        #include <stddef.h>
        #include <string.h>
        int firmfuzz_setenv(const char *, const char *, int);
        void push_stdin(const uint8_t *, size_t);
        static size_t parse_fuzz_env(const uint8_t *Data, size_t Size) {
          size_t offset = 0;
          while (offset < Size) {
            const uint8_t *nul = memchr(Data + offset, '\\0', Size - offset);
            if (!nul) break;
            size_t entry_len = (size_t)(nul - (Data + offset));
            if (entry_len == 0) { offset += 1; return offset; }
            const uint8_t *eq = memchr(Data + offset, '=', entry_len);
            if (eq) firmfuzz_setenv("HTTP_ST", "x", 1);
            offset += entry_len + 1;
          }
          return offset;
        }
        int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
          size_t env_end = parse_fuzz_env(Data, Size);
          if (env_end < Size) push_stdin(Data + env_end, Size - env_end);
          return 0;
        }
        """,
        encoding="utf-8",
    )

    abi = pipeline_runner.infer_harness_seed_abi(
        {"fuzzer_driver": str(driver)},
        {"firmware_state_model": {"environment_variables": [{"name": "HTTP_ST"}]}},
        tmp_path,
    )

    assert abi["layout_kind"] == "env_block_then_stdin"
    assert abi["parser_rules"]["runtime_parser_compatible"] is True
    assert abi["evidence"]["has_parse_env_block"] is True
    assert any(binding.get("key") == "HTTP_ST" for binding in abi["bindings"])


def test_agent7_reframes_http_header_for_positional_nul_env_fields(tmp_path, monkeypatch):
    driver = tmp_path / "ssdpcgi_main_fuzzer.c"
    driver.write_text(
        """
        #include <stdint.h>
        #include <stddef.h>
        const uint8_t *extract_field(const uint8_t *data, size_t size, size_t *off);
        int firmfuzz_setenv(const char *, const char *, int);
        void push_stdin(const uint8_t *, size_t);
        int usock_recv(int fd, void *buf, size_t count);
        int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
          size_t off = 0;
          const uint8_t *http_st = extract_field(Data, Size, &off);
          const uint8_t *remote_port = extract_field(Data, Size, &off);
          const uint8_t *server_id = extract_field(Data, Size, &off);
          firmfuzz_setenv("HTTP_ST", http_st ? (const char *)http_st : "", 1);
          firmfuzz_setenv("REMOTE_PORT", remote_port ? (const char *)remote_port : "", 1);
          firmfuzz_setenv("SERVER_ID", server_id ? (const char *)server_id : "", 1);
          if (off < Size) push_stdin(Data + off, Size - off);
          return usock_recv(0, 0, 0);
        }
        """,
        encoding="utf-8",
    )
    abi = pipeline_runner.infer_harness_seed_abi(
        {"fuzzer_driver": str(driver)},
        {"firmware_state_model": {"environment_variables": [{"name": "HTTP_ST"}]}},
        tmp_path,
    )
    assert abi["layout_kind"] == "nul_fields_then_stdin"
    assert abi["bindings"][0]["key"] == "HTTP_ST"

    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"] = abi
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "ST_header",
                    "encoding": "utf-8",
                    "data": "M-SEARCH * HTTP/1.1\r\nST: urn:test;id\r\n\r\n",
                    "input_channel": "network_packet",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    poc_record = [r for r in manifest["seed_records"] if r["kind"] == "llm_poc_likely"][0]
    payload = (tmp_path / "seeds" / poc_record["file"]).read_bytes()
    assert ok is True
    assert output["poc_seed_count"] == 1
    assert poc_record["framing_status"] == "reframed"
    assert "HTTP_ST" in poc_record["preflight_summary"]["parsed_env_keys"]
    assert payload == b"urn:test;id\x00\x00\x00"


def test_harness_seed_abi_detects_buffered_extract_field_env_layout(tmp_path):
    driver = tmp_path / "ssdpcgi_main_fuzzer.c"
    driver.write_text(
        """
        #include <stdint.h>
        #include <stddef.h>
        int extract_field(const uint8_t *data, size_t size, size_t *off, char *buf, size_t cap);
        int firmfuzz_setenv(const char *, const char *, int);
        void push_stdin(const uint8_t *, size_t);
        int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
          size_t offset = 0;
          char buf[1024];
          if (extract_field(Data, Size, &offset, buf, sizeof(buf)) == 0)
            firmfuzz_setenv("HTTP_ST", buf, 1);
          else
            firmfuzz_setenv("HTTP_ST", "ssdp:all", 1);
          if (extract_field(Data, Size, &offset, buf, 64) == 0)
            firmfuzz_setenv("REMOTE_ADDR", buf, 1);
          if (offset < Size) push_stdin(Data + offset, Size - offset);
          return 0;
        }
        """,
        encoding="utf-8",
    )

    abi = pipeline_runner.infer_harness_seed_abi(
        {"fuzzer_driver": str(driver)},
        {"firmware_state_model": {"environment_variables": [{"name": "HTTP_ST"}, {"name": "REMOTE_ADDR"}]}},
        tmp_path,
    )

    assert abi["layout_kind"] == "nul_fields_then_stdin"
    assert [field["key"] for field in abi["segments"][0]["fields"]] == ["HTTP_ST", "REMOTE_ADDR"]
    assert abi["bindings"][0]["field_index"] == 0


def test_agent7_custom_layout_degrades_to_baseline_only(tmp_path, monkeypatch):
    agent_input = _agent7_input(tmp_path)
    agent_input["harness_seed_abi"] = {
        "version": 1,
        "layout_kind": "custom",
        "segments": [],
        "bindings": [],
        "parser_rules": {"file_fixtures_policy": "firmware_state_model_only"},
    }
    monkeypatch.setattr(
        pipeline_runner,
        "_run_agent7_llm_seed_analysis",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "custom_raw",
                    "encoding": "utf-8",
                    "data": "id;uname",
                    "input_channel": "stdin",
                    "target_sink": "system",
                    "poc_likelihood": "likely",
                }
            ],
            "success",
            "",
        ),
    )

    ok, output, _ = pipeline_runner.run_agent7_seed_generator(
        pipeline_runner.load_agent_config("agent7_seed_generator"),
        agent_input,
        tmp_path / "phase_07",
        10,
    )

    manifest = json.loads((tmp_path / "seeds" / "seed_manifest.json").read_text())
    assert ok is True
    assert output["poc_seed_count"] == 0
    assert manifest["rejected_suggestions"][0]["reason"] == "custom_layout_unencoded"
    assert len(output["seed_files"]) == output["baseline_seed_count"]
