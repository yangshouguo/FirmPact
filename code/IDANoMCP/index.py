"""
Local index over IDA-NO-MCP `*_export_for_ai` output.

IDA-NO-MCP exports text files instead of serving an MCP API. This module keeps
the old tool-shaped surface area so the existing agents can keep asking for
`imports`, `decompile`, `callgraph`, and related binary-analysis facts.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import config

logger = logging.getLogger(__name__)

_ACTIVE_EXPORT_DIR: Optional[Path] = None
_ACTIVE_INDEX: Optional["IDANoMCPIndex"] = None
_HEADER_RE = re.compile(r"^\s*\*\s*([A-Za-z0-9_-]+):\s*(.*?)\s*$")
_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+|[0-9A-Fa-f]{6,}")


@dataclass
class FunctionRecord:
    name: str
    address: str
    path: Path
    export_type: str
    callers: List[str] = field(default_factory=list)
    callees: List[str] = field(default_factory=list)
    fallback_reason: str = ""
    code: str = ""

    def to_dict(self, include_code: bool = False) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "name": self.name,
            "addr": self.address,
            "address": self.address,
            "file": str(self.path),
            "export_type": self.export_type,
            "callers": list(self.callers),
            "callees": list(self.callees),
        }
        if self.fallback_reason:
            data["fallback_reason"] = self.fallback_reason
        if include_code:
            data["code"] = self.code
            data["decompiled"] = self.code
        return data


def configure_ida_no_mcp_export(export_dir: str | os.PathLike[str] | None) -> None:
    """Set the active export directory used by agent tools."""
    global _ACTIVE_EXPORT_DIR, _ACTIVE_INDEX
    if export_dir:
        path = Path(export_dir).expanduser()
        if not path.is_absolute():
            path = config.PROJECT_ROOT / path
        _ACTIVE_EXPORT_DIR = path.resolve()
        os.environ["FIRMFUZZ_IDA_NO_MCP_EXPORT_DIR"] = str(_ACTIVE_EXPORT_DIR)
    else:
        _ACTIVE_EXPORT_DIR = None
        os.environ.pop("FIRMFUZZ_IDA_NO_MCP_EXPORT_DIR", None)
    _ACTIVE_INDEX = None


def get_active_export_dir() -> Optional[Path]:
    if _ACTIVE_EXPORT_DIR:
        return _ACTIVE_EXPORT_DIR
    env_value = os.environ.get("FIRMFUZZ_IDA_NO_MCP_EXPORT_DIR") or config.IDA_NO_MCP_EXPORT_DIR
    if env_value:
        path = Path(env_value).expanduser()
        if not path.is_absolute():
            path = config.PROJECT_ROOT / path
        return path.resolve()
    return None


def list_ida_no_mcp_tools() -> str:
    tools = [
        ("survey_binary", {"detail_level": "standard"}),
        ("imports", {"offset": 0, "count": 0}),
        ("exports", {"offset": 0, "count": 0}),
        ("strings", {"offset": 0, "count": 100, "query": "optional"}),
        ("list_funcs", {"queries": "name or [names]"}),
        ("lookup_funcs", {"queries": ["function_name"]}),
        ("decompile", {"addr": "0xADDR_or_function_name"}),
        ("analyze_function", {"addr": "0xADDR_or_function_name"}),
        ("callees", {"addrs": ["0xADDR"]}),
        ("xrefs_to", {"addrs": ["0xADDR"]}),
        ("callgraph", {"roots": ["0xADDR"], "max_depth": 15, "max_nodes": 2000, "max_edges": 10000}),
    ]
    lines = [
        "IDA-NO-MCP local export tools.",
        "Tool calls read from the active *_export_for_ai directory; no network service is used.",
    ]
    for name, schema in tools:
        lines.append(f"- {name}: {json.dumps(schema, ensure_ascii=False)}")
    return "\n".join(lines)


async def call_ida_no_mcp_tool(tool_name: str, params: Dict[str, Any]) -> str:
    index = _get_active_index()
    result = index.call_tool(tool_name, params)
    if isinstance(result, str):
        return result
    return json.dumps(result, ensure_ascii=False)


def _get_active_index() -> "IDANoMCPIndex":
    global _ACTIVE_INDEX
    export_dir = get_active_export_dir()
    if export_dir is None:
        raise RuntimeError(
            "IDA-NO-MCP export directory is not configured. Run main.py without "
            "--no-server, pass --ida-export-dir, or set FIRMFUZZ_IDA_NO_MCP_EXPORT_DIR."
        )
    if _ACTIVE_INDEX is None or _ACTIVE_INDEX.export_dir != export_dir:
        _ACTIVE_INDEX = IDANoMCPIndex(export_dir)
    _ACTIVE_INDEX.load()
    return _ACTIVE_INDEX


class IDANoMCPIndex:
    """Parsed view of an IDA-NO-MCP export directory."""

    def __init__(self, export_dir: str | os.PathLike[str]):
        self.export_dir = Path(export_dir).expanduser().resolve()
        self.loaded = False
        self.functions_by_addr: Dict[str, FunctionRecord] = {}
        self.functions_by_name: Dict[str, List[FunctionRecord]] = {}
        self.imports: List[Dict[str, str]] = []
        self.imports_by_addr: Dict[str, Dict[str, str]] = {}
        self.imports_by_name: Dict[str, List[Dict[str, str]]] = {}
        self.exports: List[Dict[str, str]] = []
        self.strings: List[Dict[str, str]] = []

    def is_ready(self) -> Tuple[bool, str]:
        if not self.export_dir.exists():
            return False, f"export directory does not exist: {self.export_dir}"
        if not (self.export_dir / "decompile").exists() and not (self.export_dir / "disassembly").exists():
            return False, f"export directory has no decompile/disassembly folders: {self.export_dir}"
        try:
            self.load()
        except Exception as exc:
            return False, f"failed to load IDA-NO-MCP export: {exc}"
        if not self.functions_by_addr:
            return False, f"no exported functions found in {self.export_dir}"
        return True, "ready"

    def load(self) -> None:
        if self.loaded:
            return
        if not self.export_dir.exists():
            raise FileNotFoundError(self.export_dir)
        self._load_functions()
        self._load_imports()
        self._load_exports()
        self._load_strings()
        self.loaded = True
        logger.info(
            "Loaded IDA-NO-MCP export index: %s functions, %s imports from %s",
            len(self.functions_by_addr),
            len(self.imports),
            self.export_dir,
        )

    def call_tool(self, tool_name: str, params: Dict[str, Any]) -> Any:
        tool = str(tool_name or "").strip()
        handlers = {
            "survey_binary": self._tool_survey_binary,
            "imports": self._tool_imports,
            "exports": self._tool_exports,
            "strings": self._tool_strings,
            "list_funcs": self._tool_list_funcs,
            "lookup_funcs": self._tool_lookup_funcs,
            "get_function_by_name": self._tool_get_function_by_name,
            "decompile": self._tool_decompile,
            "analyze_function": self._tool_analyze_function,
            "callees": self._tool_callees,
            "xrefs_to": self._tool_xrefs_to,
            "callgraph": self._tool_callgraph,
            "server_health": lambda _params: {"status": "ok", "backend": "IDA-NO-MCP", "export_dir": str(self.export_dir)},
        }
        handler = handlers.get(tool)
        if handler is None:
            available = ", ".join(sorted(handlers))
            raise ValueError(f"tool_not_supported: '{tool}' not in available tools. Available: [{available}]")
        return handler(params or {})

    def _load_functions(self) -> None:
        for subdir, glob_pattern in (("decompile", "*.c"), ("disassembly", "*.asm")):
            base = self.export_dir / subdir
            if not base.exists():
                continue
            for path in sorted(base.glob(glob_pattern)):
                record = self._parse_function_file(path, subdir)
                if not record:
                    continue
                self.functions_by_addr[record.address] = record
                self.functions_by_name.setdefault(_name_key(record.name), []).append(record)

    def _parse_function_file(self, path: Path, default_export_type: str) -> Optional[FunctionRecord]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.warning("Failed to read exported function %s: %s", path, exc)
            return None

        header: Dict[str, str] = {}
        body_start = 0
        in_header = False
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if idx == 0 and stripped == "/*":
                in_header = True
                continue
            if in_header and stripped == "*/":
                body_start = idx + 1
                break
            if in_header:
                match = _HEADER_RE.match(line)
                if match:
                    header[match.group(1).lower()] = match.group(2).strip()

        raw_addr = header.get("func-address") or path.stem
        addr = _normalize_addr(raw_addr)
        if not addr:
            return None
        name = header.get("func-name") or f"sub_{addr[2:].upper()}"
        export_type = header.get("export-type") or default_export_type
        callers = _parse_addr_list(header.get("callers", ""))
        callees = _parse_addr_list(header.get("callees", ""))
        body = "\n".join(lines[body_start:]).strip() if body_start else text.strip()
        return FunctionRecord(
            name=name.strip(),
            address=addr,
            path=path,
            export_type=export_type.strip(),
            callers=callers,
            callees=callees,
            fallback_reason=header.get("fallback-reason", ""),
            code=body,
        )

    def _load_imports(self) -> None:
        self.imports = self._load_symbol_table("imports.txt", imported=True)
        for item in self.imports:
            addr = item["addr"]
            name = item["imported_name"]
            self.imports_by_addr[addr] = item
            self.imports_by_name.setdefault(_name_key(name), []).append(item)
            self.imports_by_name.setdefault(_base_name(name), []).append(item)

    def _load_exports(self) -> None:
        self.exports = self._load_symbol_table("exports.txt", imported=False)

    def _load_symbol_table(self, filename: str, imported: bool) -> List[Dict[str, str]]:
        path = self.export_dir / filename
        if not path.exists():
            return []
        out: List[Dict[str, str]] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        for line in lines:
            text = line.strip()
            if not text or text.startswith("#") or ":" not in text:
                continue
            raw_addr, name = text.split(":", 1)
            addr = _normalize_addr(raw_addr)
            if not addr:
                continue
            clean_name = name.strip()
            display_name = _base_name(clean_name) if imported else clean_name
            item = {
                "addr": addr,
                "address": addr,
                "name": display_name,
            }
            if imported:
                item["imported_name"] = display_name
                item["raw_imported_name"] = clean_name
            out.append(item)
        return out

    def _load_strings(self) -> None:
        path = self.export_dir / "strings.txt"
        if not path.exists():
            return
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        for line in lines:
            text = line.strip()
            if not text or text.startswith("#") or "|" not in text:
                continue
            parts = [part.strip() for part in text.split("|", 3)]
            if len(parts) < 4:
                continue
            addr = _normalize_addr(parts[0])
            if not addr:
                continue
            self.strings.append(
                {
                    "addr": addr,
                    "address": addr,
                    "length": parts[1],
                    "type": parts[2],
                    "string": parts[3],
                }
            )

    def _tool_survey_binary(self, params: Dict[str, Any]) -> Dict[str, Any]:
        del params
        entrypoints = self._rank_entrypoint_candidates()
        return {
            "backend": "IDA-NO-MCP",
            "export_dir": str(self.export_dir),
            "function_count": len(self.functions_by_addr),
            "import_count": len(self.imports),
            "export_count": len(self.exports),
            "entrypoints": entrypoints,
        }

    def _tool_imports(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._page({"data": self.imports, "total": len(self.imports)}, params)

    def _tool_exports(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._page({"data": self.exports, "total": len(self.exports)}, params)

    def _tool_strings(self, params: Dict[str, Any]) -> Dict[str, Any]:
        query = str(params.get("query") or "").lower()
        data = self.strings
        if query and query != "optional":
            data = [item for item in data if query in item.get("string", "").lower()]
        return self._page({"data": data, "total": len(data)}, params)

    def _tool_list_funcs(self, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        queries = _as_queries(params.get("queries") or params.get("query") or params.get("name") or "")
        if not queries:
            queries = [""]
        return [
            {
                "query": query,
                "data": [record.to_dict() for record in self._find_function_matches(query)],
            }
            for query in queries
        ]

    def _tool_lookup_funcs(self, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        queries = _as_queries(params.get("queries") or params.get("query") or params.get("name") or params.get("addr") or "")
        out: List[Dict[str, Any]] = []
        for query in queries:
            matches = self._find_function_matches(query)
            fn = matches[0].to_dict() if matches else self._lookup_import_as_function(query)
            out.append(
                {
                    "query": query,
                    "fn": fn,
                    "matches": [record.to_dict() for record in matches],
                }
            )
        return out

    def _tool_get_function_by_name(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = str(params.get("name") or params.get("query") or "").strip()
        matches = self._find_function_matches(name)
        if not matches:
            return {"fn": self._lookup_import_as_function(name), "matches": []}
        return {"fn": matches[0].to_dict(), "matches": [record.to_dict() for record in matches]}

    def _tool_decompile(self, params: Dict[str, Any]) -> Dict[str, Any]:
        record = self._resolve_function(params.get("addr") or params.get("name") or params.get("query"))
        if not record:
            raise ValueError(f"function_not_found: {params.get('addr') or params.get('name')}")
        data = record.to_dict(include_code=True)
        data["source"] = str(record.path)
        return data

    def _tool_analyze_function(self, params: Dict[str, Any]) -> Dict[str, Any]:
        record = self._resolve_function(params.get("addr") or params.get("name") or params.get("query"))
        if not record:
            raise ValueError(f"function_not_found: {params.get('addr') or params.get('name')}")
        return {
            **record.to_dict(include_code=True),
            "caller_details": [self._node_for_addr(addr) for addr in record.callers],
            "callee_details": [self._node_for_addr(addr) for addr in record.callees],
        }

    def _tool_callees(self, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for value in _as_queries(params.get("addrs") or params.get("addr") or params.get("name") or ""):
            record = self._resolve_function(value)
            if not record:
                out.append({"addr": value, "callees": []})
                continue
            out.append(
                {
                    "addr": record.address,
                    "name": record.name,
                    "callees": [self._node_for_addr(addr) for addr in record.callees],
                }
            )
        return out

    def _tool_xrefs_to(self, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for value in _as_queries(params.get("addrs") or params.get("addr") or params.get("name") or ""):
            target = self._resolve_addr(value)
            if not target:
                out.append({"addr": value, "xrefs": []})
                continue
            callers = set(self.functions_by_addr.get(target, FunctionRecord("", target, Path(), "")).callers)
            if not callers:
                callers = {
                    record.address
                    for record in self.functions_by_addr.values()
                    if target in record.callees
                }
            out.append(
                {
                    "addr": target,
                    "name": self._node_for_addr(target).get("name", target),
                    "xrefs": [self._node_for_addr(addr) for addr in sorted(callers, key=_addr_sort_key)],
                }
            )
        return out

    def _tool_callgraph(self, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        roots = _as_queries(params.get("roots") or params.get("root") or params.get("addrs") or params.get("addr") or "")
        max_depth = _as_int(params.get("max_depth"), 15)
        max_nodes = _as_int(params.get("max_nodes"), 2000)
        max_edges = _as_int(params.get("max_edges"), 10000)
        graphs = []
        for root in roots:
            root_addr = self._resolve_addr(root)
            if not root_addr:
                graphs.append({"root": str(root), "nodes": [], "edges": [], "error": "root_not_found"})
                continue
            graphs.append(self._build_callgraph(root_addr, max_depth, max_nodes, max_edges))
        return graphs

    def _build_callgraph(self, root_addr: str, max_depth: int, max_nodes: int, max_edges: int) -> Dict[str, Any]:
        nodes: Dict[str, Dict[str, str]] = {}
        edges: List[Dict[str, str]] = []
        queue: List[Tuple[str, int]] = [(root_addr, 0)]
        visited: Set[str] = set()
        while queue and len(nodes) < max_nodes and len(edges) < max_edges:
            addr, depth = queue.pop(0)
            if addr in visited:
                continue
            visited.add(addr)
            nodes[addr] = self._node_for_addr(addr)
            record = self.functions_by_addr.get(addr)
            if not record or depth >= max_depth:
                continue
            for callee in record.callees:
                if len(edges) >= max_edges:
                    break
                nodes.setdefault(callee, self._node_for_addr(callee))
                edges.append({"from": addr, "to": callee, "type": "call"})
                if callee in self.functions_by_addr and callee not in visited:
                    queue.append((callee, depth + 1))
                if len(nodes) >= max_nodes:
                    break
        return {
            "root": root_addr,
            "nodes": list(nodes.values()),
            "edges": edges,
            "truncated": bool(queue or len(edges) >= max_edges or len(nodes) >= max_nodes),
        }

    def _rank_entrypoint_candidates(self) -> List[Dict[str, Any]]:
        candidates: List[Tuple[int, Dict[str, Any]]] = []
        receiver_names = {"recv", "recvfrom", "recvmsg", "read", "readv", "fread", "fgets", "getline", "getenv"}
        receiver_addrs = {
            item["addr"]
            for item in self.imports
            if _base_name(item.get("imported_name", "")) in receiver_names
        }
        for record in self.functions_by_addr.values():
            score, reason, receiver = self._score_entry_candidate(record, receiver_addrs, receiver_names)
            if score <= 0:
                continue
            item = {
                "name": record.name,
                "addr": record.address,
                "address": record.address,
                "reason": reason,
                "receiver": receiver or "unknown",
                "score": score,
            }
            candidates.append((score, item))

        if not candidates:
            for record in self.functions_by_addr.values():
                if not record.callers or record.name == "main" or record.name.endswith("_main"):
                    candidates.append(
                        (
                            1,
                            {
                                "name": record.name,
                                "addr": record.address,
                                "address": record.address,
                                "reason": "exported function candidate",
                                "receiver": "unknown",
                                "score": 1,
                            },
                        )
                    )

        candidates.sort(key=lambda pair: (-pair[0], pair[1]["name"].lower(), _addr_sort_key(pair[1]["addr"])))
        return [item for _, item in candidates[:200]]

    def _score_entry_candidate(
        self,
        record: FunctionRecord,
        receiver_addrs: Set[str],
        receiver_names: Set[str],
    ) -> Tuple[int, str, str]:
        name = record.name.lower()
        score = 0
        reasons: List[str] = []
        receiver = ""
        if record.name == "main":
            score += 80
            reasons.append("main function")
        if name.endswith("_main"):
            score += 100
            reasons.append("protocol-style main function")
        for marker in ("cgi", "http", "hnap", "soap", "request", "handler", "dispatch", "service", "login", "auth"):
            if marker in name:
                score += 35
                reasons.append(f"name contains {marker}")
                break
        for callee in record.callees:
            node_name = self._node_for_addr(callee).get("name", "")
            base = _base_name(node_name)
            if callee in receiver_addrs or base in receiver_names:
                score += 70
                receiver = base or node_name
                reasons.append(f"calls receiver {receiver}")
                break
        if not record.callers:
            score += 10
            reasons.append("no exported callers")
        return score, "; ".join(reasons) or "ranked export candidate", receiver

    def _find_function_matches(self, query: Any) -> List[FunctionRecord]:
        text = str(query or "").strip()
        if not text:
            return sorted(self.functions_by_addr.values(), key=lambda record: _addr_sort_key(record.address))
        addr = _normalize_addr(text)
        if addr and addr in self.functions_by_addr:
            return [self.functions_by_addr[addr]]
        key = _name_key(text)
        exact = self.functions_by_name.get(key, [])
        if exact:
            return list(exact)
        base = _base_name(text)
        matches = [
            record
            for record in self.functions_by_addr.values()
            if _base_name(record.name) == base or base in _name_key(record.name)
        ]
        return sorted(matches, key=lambda record: (record.name.lower(), _addr_sort_key(record.address)))[:50]

    def _lookup_import_as_function(self, query: Any) -> Optional[Dict[str, str]]:
        text = str(query or "").strip()
        addr = _normalize_addr(text)
        if addr and addr in self.imports_by_addr:
            item = self.imports_by_addr[addr]
            return {"name": item["imported_name"], "addr": addr, "address": addr, "imported": True}
        key = _name_key(text)
        items = self.imports_by_name.get(key) or self.imports_by_name.get(_base_name(text)) or []
        if not items:
            return None
        item = items[0]
        return {"name": item["imported_name"], "addr": item["addr"], "address": item["addr"], "imported": True}

    def _resolve_function(self, value: Any) -> Optional[FunctionRecord]:
        matches = self._find_function_matches(value)
        return matches[0] if matches else None

    def _resolve_addr(self, value: Any) -> str:
        addr = _normalize_addr(str(value or ""))
        if addr and (addr in self.functions_by_addr or addr in self.imports_by_addr):
            return addr
        record = self._resolve_function(value)
        if record:
            return record.address
        imported = self._lookup_import_as_function(value)
        if imported:
            return imported["addr"]
        return addr or ""

    def _node_for_addr(self, addr: str) -> Dict[str, str]:
        norm = _normalize_addr(addr) or str(addr)
        record = self.functions_by_addr.get(norm)
        if record:
            return {"addr": record.address, "address": record.address, "name": record.name, "file": str(record.path)}
        imported = self.imports_by_addr.get(norm)
        if imported:
            return {"addr": norm, "address": norm, "name": imported.get("imported_name", norm), "imported": "true"}
        return {"addr": norm, "address": norm, "name": norm}

    def _page(self, payload: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
        data = list(payload.get("data", []))
        offset = max(0, _as_int(params.get("offset"), 0))
        count = _as_int(params.get("count"), 0)
        sliced = data[offset:] if count <= 0 else data[offset : offset + count]
        return {**payload, "data": sliced, "offset": offset, "count": len(sliced)}


def _normalize_addr(value: Any) -> str:
    text = str(value or "").strip()
    if not text or text.lower() == "unknown":
        return ""
    match = _ADDR_RE.search(text)
    if match:
        text = match.group(0)
    try:
        if text.lower().startswith("0x"):
            number = int(text, 16)
        else:
            number = int(text, 16)
    except ValueError:
        return ""
    return f"0x{number:x}"


def _parse_addr_list(text: str) -> List[str]:
    value = str(text or "").strip()
    if not value or value.lower() == "none":
        return []
    out: List[str] = []
    for match in _ADDR_RE.finditer(value):
        addr = _normalize_addr(match.group(0))
        if addr and addr not in out:
            out.append(addr)
    return out


def _as_queries(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, tuple):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value or "").strip()
    if not text:
        return []
    return [text]


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _name_key(name: str) -> str:
    return str(name or "").strip().lower().lstrip(".")


def _base_name(name: str) -> str:
    text = _name_key(name)
    for prefix in ("__imp_", "_imp_", "j_"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    for suffix in ("@plt", "_plt"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
    if "@@" in text:
        text = text.split("@@", 1)[0]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text


def _addr_sort_key(addr: str) -> int:
    norm = _normalize_addr(addr)
    if not norm:
        return 0
    return int(norm, 16)
