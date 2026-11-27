"""Configuration used by the standalone IDA-NO-MCP adapter.

The adapter must remain importable without the removed ``autogen_system``
package.  Keep its small configuration surface local to this package.
"""

from __future__ import annotations

import configparser
import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
_CONFIG = configparser.ConfigParser()
_CONFIG.read(PROJECT_ROOT / "proj.conf")

IDA_NO_MCP_SCRIPT_PATH = _CONFIG.get(
    "IDA_NO_MCP",
    "SCRIPT_PATH",
    fallback=str(PROJECT_ROOT / "third_party" / "IDA-NO-MCP" / "INP.py"),
)
IDA_NO_MCP_IDA_PATH = _CONFIG.get(
    "IDA_NO_MCP",
    "IDA_PATH",
    fallback=(
        os.environ.get("IDA_NO_MCP_IDA_PATH")
        or os.environ.get("IDAT_PATH")
        or os.environ.get("IDA_PATH")
        or ""
    ),
)
IDA_NO_MCP_EXPORT_ROOT = _CONFIG.get(
    "IDA_NO_MCP",
    "EXPORT_ROOT",
    fallback=str(PROJECT_ROOT / "fuzz_outputs" / "ida_no_mcp_exports"),
)
IDA_NO_MCP_EXPORT_DIR = _CONFIG.get(
    "IDA_NO_MCP",
    "EXPORT_DIR",
    fallback=os.environ.get("FIRMFUZZ_IDA_NO_MCP_EXPORT_DIR", ""),
)
IDA_NO_MCP_EXPORT_TIMEOUT = _CONFIG.getint(
    "IDA_NO_MCP", "EXPORT_TIMEOUT", fallback=1800
)
IDA_NO_MCP_SKIP_AUTO_ANALYSIS = _CONFIG.getboolean(
    "IDA_NO_MCP", "SKIP_AUTO_ANALYSIS", fallback=False
)
IDA_NO_MCP_FORCE_REEXPORT = _CONFIG.getboolean(
    "IDA_NO_MCP", "FORCE_REEXPORT", fallback=False
)
PIPELINE_OUTPUT_DIR = _CONFIG.get(
    "PIPELINE", "OUTPUT_DIR", fallback=str(PROJECT_ROOT / "fuzz_outputs")
)
