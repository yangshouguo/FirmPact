from pathlib import Path

import pipeline_runner


def test_tool_paths_are_loaded_from_project_config(tmp_path, monkeypatch):
    config_path = tmp_path / "proj.conf"
    config_path.write_text(
        """
[CLAUDE]
CMD = /configured/claude
MODEL = configured-model

[IDA_NO_MCP]
IDA_PATH = /configured/idat
SCRIPT_PATH = /configured/INP.py
EXPORT_ROOT = ./exports
""".strip()
    )
    monkeypatch.setattr(pipeline_runner, "PROJECT_CONFIG", config_path)
    monkeypatch.setattr(pipeline_runner, "PROJECT_ROOT", tmp_path)
    monkeypatch.delenv("CLAUDE_CMD", raising=False)
    monkeypatch.delenv("CLAUDE_MODEL", raising=False)
    monkeypatch.delenv("IDA_NO_MCP_IDA_PATH", raising=False)
    monkeypatch.delenv("IDAT_PATH", raising=False)
    monkeypatch.delenv("IDA_PATH", raising=False)

    assert pipeline_runner.resolve_claude_cmd() == "/configured/claude"
    assert pipeline_runner.resolve_claude_model() == "configured-model"
    assert pipeline_runner.resolve_ida_path() == "/configured/idat"
    assert pipeline_runner.resolve_ida_script_path() == "/configured/INP.py"
    assert pipeline_runner.resolve_default_export_dir("/tmp/fw.bin") == str((tmp_path / "exports" / "fw.bin_export_for_ai").resolve())


def test_cli_and_environment_override_project_config(tmp_path, monkeypatch):
    config_path = tmp_path / "proj.conf"
    config_path.write_text(
        """
[CLAUDE]
CMD = /configured/claude
MODEL = configured-model

[IDA_NO_MCP]
IDA_PATH = /configured/idat
""".strip()
    )
    monkeypatch.setattr(pipeline_runner, "PROJECT_CONFIG", config_path)
    monkeypatch.setenv("CLAUDE_CMD", "/env/claude")
    monkeypatch.setenv("CLAUDE_MODEL", "env-model")
    monkeypatch.setenv("IDA_NO_MCP_IDA_PATH", "/env/idat")

    assert pipeline_runner.resolve_claude_cmd() == "/env/claude"
    assert pipeline_runner.resolve_claude_cmd("/cli/claude") == "/cli/claude"
    assert pipeline_runner.resolve_claude_model({"llm": {"model_hint": "agent-model"}}) == "env-model"
    assert pipeline_runner.resolve_ida_path() == "/env/idat"
    assert pipeline_runner.resolve_ida_path("/cli/idat") == "/cli/idat"
