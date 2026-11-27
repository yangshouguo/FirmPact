"""
IDA batch runner for IDA-NO-MCP.

Invoked by IDA with:
  -Sida_no_mcp_batch_runner.py <INP.py> <export_dir> <skip_auto_analysis> <force_reexport>
"""

import importlib.util
import os
import sys
import traceback


def _argv():
    try:
        import idc

        argc = int(idc.eval_idc("ARGV.count"))
        return [idc.eval_idc("ARGV[{}]".format(i)) for i in range(argc)]
    except Exception:
        return list(sys.argv)


def _as_bool(value):
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def main():
    args = _argv()
    inp_path = args[1] if len(args) > 1 else ""
    export_dir = args[2] if len(args) > 2 else None
    skip_auto_analysis = _as_bool(args[3]) if len(args) > 3 else False
    force_reexport = _as_bool(args[4]) if len(args) > 4 else False

    if not inp_path or not os.path.exists(inp_path):
        raise RuntimeError("IDA-NO-MCP INP.py not found: {}".format(inp_path))

    spec = importlib.util.spec_from_file_location("ida_no_mcp_inp", inp_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load IDA-NO-MCP script: {}".format(inp_path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    module.do_export_sync(
        export_dir=export_dir,
        skip_auto_analysis=skip_auto_analysis,
        force_reexport=force_reexport,
    )


if __name__ == "__main__":
    exit_code = 0
    try:
        main()
    except Exception:
        exit_code = 1
        traceback.print_exc()
    finally:
        try:
            import ida_pro

            ida_pro.qexit(exit_code)
        except Exception:
            if exit_code:
                sys.exit(exit_code)
