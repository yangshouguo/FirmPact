from pathlib import Path

import IDANoMCP
from IDANoMCP import config
from IDANoMCP.index import IDANoMCPIndex


def test_ida_no_mcp_package_imports_without_legacy_autogen_package():
    assert IDANoMCP.IDANoMCPExporter is not None
    assert config.PROJECT_ROOT == Path(__file__).resolve().parent.parent


def test_ida_no_mcp_index_loads_minimal_export(tmp_path):
    decompile = tmp_path / "decompile"
    decompile.mkdir()
    (decompile / "1000.c").write_text(
        """/*
 * func-name: handler
 * func-address: 0x1000
 * callers:
 * callees: 0x2000
 */
int handler(void) { return 0; }
""",
        encoding="utf-8",
    )

    index = IDANoMCPIndex(tmp_path)
    ready, reason = index.is_ready()

    assert ready, reason
    assert "0x1000" in index.functions_by_addr
    assert index.functions_by_addr["0x1000"].name == "handler"
