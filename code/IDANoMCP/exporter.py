"""
IDA-NO-MCP batch exporter.

This starts IDA in headless/batch mode with the IDA-NO-MCP `INP.py` script and
then points the local index at the completed `*_export_for_ai` directory.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import config as cfg
from .index import IDANoMCPIndex, configure_ida_no_mcp_export

logger = logging.getLogger(__name__)


class IDANoMCPExporter:
    """Run IDA-NO-MCP once and expose the resulting export directory."""

    STARTUP_TIMEOUT = cfg.IDA_NO_MCP_EXPORT_TIMEOUT

    def __init__(
        self,
        target_binary: str,
        export_dir: str | os.PathLike[str] | None = None,
        ida_path: str | os.PathLike[str] | None = None,
        script_path: str | os.PathLike[str] | None = None,
        skip_auto_analysis: bool | None = None,
        force_reexport: bool | None = None,
    ):
        self.original_binary = Path(target_binary).expanduser().resolve()
        self.analysis_binary = self._stage_binary(self.original_binary)
        if export_dir:
            raw_export_dir = Path(export_dir).expanduser()
            if not raw_export_dir.is_absolute():
                raw_export_dir = cfg.PROJECT_ROOT / raw_export_dir
            self.export_dir = raw_export_dir.resolve()
        else:
            self.export_dir = self._default_export_dir()
        self.ida_path = Path(ida_path).expanduser() if ida_path else None
        raw_script_path = Path(script_path).expanduser() if script_path else Path(cfg.IDA_NO_MCP_SCRIPT_PATH).expanduser()
        if not raw_script_path.is_absolute():
            raw_script_path = cfg.PROJECT_ROOT / raw_script_path
        self.script_path = raw_script_path.resolve()
        self.runner_path = Path(__file__).with_name("ida_no_mcp_batch_runner.py").resolve()
        self.skip_auto_analysis = cfg.IDA_NO_MCP_SKIP_AUTO_ANALYSIS if skip_auto_analysis is None else bool(skip_auto_analysis)
        self.force_reexport = cfg.IDA_NO_MCP_FORCE_REEXPORT if force_reexport is None else bool(force_reexport)
        self.process: Optional[subprocess.Popen] = None
        self.stdout_log_path: Optional[Path] = None
        self.stderr_log_path: Optional[Path] = None
        self.returncode: Optional[int] = None
        self._stdout_handle = None
        self._stderr_handle = None

    def start(self) -> bool:
        """Run the export to completion."""
        if not self.original_binary.exists():
            logger.error("Target binary not found: %s", self.original_binary)
            return False
        if not self.script_path.exists():
            logger.error("IDA-NO-MCP script not found: %s", self.script_path)
            return False

        ida_executable = self._resolve_ida_executable()
        if not ida_executable:
            logger.error(
                "Could not find IDA batch executable. Set [IDA_NO_MCP] IDA_PATH "
                "or IDA_NO_MCP_IDA_PATH."
            )
            return False

        self.export_dir.mkdir(parents=True, exist_ok=True)
        log_dir = Path(cfg.PIPELINE_OUTPUT_DIR) / "ida_no_mcp_logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        self.stdout_log_path = log_dir / f"ida_no_mcp_{timestamp}.stdout.log"
        self.stderr_log_path = log_dir / f"ida_no_mcp_{timestamp}.stderr.log"

        script_arg = self._build_script_argument()
        command = [
            str(ida_executable),
            "-A",
            script_arg,
            str(self.analysis_binary),
        ]
        logger.info("Starting IDA-NO-MCP export for: %s", self.analysis_binary)
        logger.info("IDA-NO-MCP export directory: %s", self.export_dir)
        logger.info("IDA-NO-MCP script: %s", self.script_path)
        logger.debug("IDA-NO-MCP command: %s", command)

        try:
            self._stdout_handle = self.stdout_log_path.open("w", encoding="utf-8")
            self._stderr_handle = self.stderr_log_path.open("w", encoding="utf-8")
            self.process = subprocess.Popen(
                command,
                stdout=self._stdout_handle,
                stderr=self._stderr_handle,
                start_new_session=True,
                text=True,
            )
            try:
                self.returncode = self.process.wait(timeout=self.STARTUP_TIMEOUT)
            except subprocess.TimeoutExpired:
                logger.error("IDA-NO-MCP export timed out after %ss", self.STARTUP_TIMEOUT)
                self.stop()
                return False
        except Exception as exc:
            logger.error("Failed to start IDA-NO-MCP export: %s", exc)
            return False
        finally:
            self._close_logs()

        if self.returncode != 0:
            logger.error("IDA-NO-MCP export failed with return code %s", self.returncode)
            return False

        ready, reason = self.ping_server()
        if not ready:
            logger.error("IDA-NO-MCP export did not produce a usable index: %s", reason)
            return False

        configure_ida_no_mcp_export(self.export_dir)
        logger.info("IDA-NO-MCP export ready: %s", self.export_dir)
        return True

    def ping_server(self) -> Tuple[bool, str]:
        """Compatibility health check: validate the local export index."""
        index = IDANoMCPIndex(self.export_dir)
        return index.is_ready()

    def health_check(self) -> bool:
        ready, _ = self.ping_server()
        return ready

    def stop(self) -> None:
        """Terminate a still-running export process, if any."""
        if self.process and self.process.poll() is None:
            try:
                os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                self.process.wait(timeout=10)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
                except Exception:
                    pass
        self._close_logs()

    def restart(self) -> bool:
        self.stop()
        return self.start()

    def get_process_diagnostics(self) -> Dict[str, Any]:
        stdout_tail = self._tail(self.stdout_log_path)
        stderr_tail = self._tail(self.stderr_log_path)
        return {
            "pid": self.process.pid if self.process else None,
            "returncode": self.returncode if self.returncode is not None else (self.process.poll() if self.process else None),
            "analysis_binary": str(self.analysis_binary),
            "export_dir": str(self.export_dir),
            "stdout_log_path": str(self.stdout_log_path) if self.stdout_log_path else None,
            "stderr_log_path": str(self.stderr_log_path) if self.stderr_log_path else None,
            "stdout_tail": stdout_tail,
            "stderr_tail": stderr_tail,
        }

    def _default_export_dir(self) -> Path:
        if cfg.IDA_NO_MCP_EXPORT_DIR:
            path = Path(cfg.IDA_NO_MCP_EXPORT_DIR).expanduser()
            if not path.is_absolute():
                path = cfg.PROJECT_ROOT / path
            return path.resolve()
        export_root = Path(cfg.IDA_NO_MCP_EXPORT_ROOT).expanduser()
        if not export_root.is_absolute():
            export_root = cfg.PROJECT_ROOT / export_root
        return (export_root / f"{self.original_binary.name}_export_for_ai").resolve()

    def _stage_binary(self, target: Path) -> Path:
        staging_root = Path(cfg.PIPELINE_OUTPUT_DIR) / "ida_input_staging"
        if not staging_root.is_absolute():
            staging_root = cfg.PROJECT_ROOT / staging_root
        staging_root.mkdir(parents=True, exist_ok=True)
        staged = staging_root / target.name
        try:
            if not staged.exists() or target.stat().st_mtime_ns != staged.stat().st_mtime_ns or target.stat().st_size != staged.stat().st_size:
                shutil.copy2(target, staged)
            return staged.resolve()
        except OSError as exc:
            logger.warning("Could not stage binary for IDA DB creation, using original path: %s", exc)
            return target

    def _resolve_ida_executable(self) -> Optional[Path]:
        configured = (
            self.ida_path
            or _path_from_env("IDA_NO_MCP_IDA_PATH")
            or _path_from_env("IDAT_PATH")
            or _path_from_env("IDA_PATH")
            or (Path(cfg.IDA_NO_MCP_IDA_PATH).expanduser() if cfg.IDA_NO_MCP_IDA_PATH else None)
        )
        if configured and configured.exists():
            return configured.resolve()
        for name in ("idat64", "idat", "ida64", "ida"):
            found = shutil.which(name)
            if found:
                return Path(found).resolve()
        app_candidates = []
        applications = Path("/Applications")
        if applications.exists():
            for pattern in ("IDA*.app/Contents/MacOS/idat64", "IDA*.app/Contents/MacOS/idat", "IDA*.app/Contents/MacOS/ida64", "IDA*.app/Contents/MacOS/ida"):
                app_candidates.extend(applications.glob(pattern))
        for candidate in sorted(app_candidates):
            if candidate.exists():
                return candidate.resolve()
        return None

    def _build_script_argument(self) -> str:
        # IDA receives the script and its arguments as a single -S value.
        skip_flag = "1" if self.skip_auto_analysis else "0"
        force_flag = "1" if self.force_reexport else "0"
        return f'-S"{self.runner_path}" "{self.script_path}" "{self.export_dir}" {skip_flag} {force_flag}'

    def _tail(self, path: Optional[Path], limit: int = 4000) -> str:
        if not path or not path.exists():
            return ""
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return text[-limit:]

    def _close_logs(self) -> None:
        for handle_name in ("_stdout_handle", "_stderr_handle"):
            handle = getattr(self, handle_name, None)
            if handle:
                try:
                    handle.close()
                except Exception:
                    pass
                setattr(self, handle_name, None)


def _path_from_env(name: str) -> Optional[Path]:
    value = os.environ.get(name)
    if not value:
        return None
    return Path(value).expanduser()
