#!/usr/bin/env python3
"""Unified Firm-Slice-Fuzz entry point.

This compatibility wrapper keeps the documented command

    python3 main.py <target_binary>

on the same implementation path as pipeline_runner.py.  When only a target
binary is provided, pipeline_runner performs the configured IDA-NO-MCP export
first and then runs the JSON-configured Claude agent pipeline.
"""

from pipeline_runner import main


if __name__ == "__main__":
    main()
