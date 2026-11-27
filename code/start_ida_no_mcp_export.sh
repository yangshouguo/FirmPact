#!/bin/bash
# Export IDA-NO-MCP data for a target binary.
# Usage: ./start_ida_no_mcp_export.sh /path/to/binary [export_dir]

set -e

if [ -z "$1" ]; then
    echo "Usage: $0 <target_binary> [export_dir]"
    echo "Example: $0 ~/firmware/cgibin ./fuzz_outputs/ida_no_mcp_exports/cgibin_export_for_ai"
    exit 1
fi

target_bin="$1"
export_dir="${2:-}"

if [ ! -f "$target_bin" ]; then
    echo "Error: Binary not found: $target_bin"
    exit 1
fi

echo "Exporting IDA-NO-MCP data for: $target_bin"
uv run python - "$target_bin" "$export_dir" <<'PY'
import sys
from IDANoMCP import IDANoMCPExporter

target = sys.argv[1]
export_dir = sys.argv[2] or None
exporter = IDANoMCPExporter(target, export_dir=export_dir)
raise SystemExit(0 if exporter.start() else 1)
PY
