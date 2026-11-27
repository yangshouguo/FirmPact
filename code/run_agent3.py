#!/usr/bin/env python3
"""
Agent3 — Call Graph Slicing (Deterministic)

Reads entry_points and sink_functions from Phase 1 output, builds a call graph
from decompile/*.c headers in the IDA-NO-MCP export directory, then
BFS-traverses to find source-to-sink paths. Also applies semantic relevance
labeling (merged Agent3.1 logic).

Usage:
    python3 run_agent3.py \\
        --entry-points pipeline_output/phase_01/agent1_entry_identifier/agent1_entry_identifier_output.json \\
        --sink-functions pipeline_output/phase_01/agent2_sink_identifier/agent2_sink_identifier_output.json \\
        --ida-export-dir ./ida_no_mcp_exports/cgibin_dir645_1.03_export_for_ai \\
        --output-dir ./pipeline_output/phase_02
"""

import argparse
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from semantic_contracts import build_semantic_contract


# ── Semantic Relevance Heuristics (merged Agent3.1) ─────────────────────

NON_STUB_KEYWORDS = {
    "recv", "read", "getenv", "request", "query", "body", "content", "header",
    "parse", "parser", "decode", "unescape", "dispatch", "handler", "callback",
    "route", "auth", "session", "token", "cookie", "xml", "json", "tlv",
    "ixml", "xmldb", "xmldbc", "config", "nvram", "uci", "ubus",
    "param", "node", "action", "service", "method", "command", "cmd",
    "format", "sprintf", "snprintf", "strcat", "strcpy", "memcpy", "ephp", "upnp",
}

SAFE_STUB_KEYWORDS = {
    "log", "debug", "trace", "print_status", "time", "date", "sleep",
}

STATEFUL_OR_SIDE_EFFECT_KEYWORDS = {
    "lock", "unlock", "release", "cleanup", "free", "del", "delete",
    "unlink", "remove", "rename", "write", "save", "commit",
}

RUNTIME_FUNCTIONS = {
    "abort", "atoi", "calloc", "close", "exit", "fclose", "fopen",
    "fprintf", "free", "fread", "fwrite", "getenv", "getpid", "malloc",
    "memcmp", "memcpy", "memset", "open", "printf", "puts", "read",
    "realloc", "snprintf", "sprintf", "strcasecmp", "strcat", "strchr",
    "strcmp", "strcpy", "strlen", "strncasecmp", "strncmp", "system",
    "unlink", "write",
}

PROTOCOL_KEYWORDS = {"cgi", "http", "hnap", "soap", "main"}
RECEIVER_KEYWORDS = {"http", "hnap", "soap", "cgi"}

DEFAULT_MAX_PATHS_PER_SINK = 8
DEFAULT_MAX_PATH_DEPTH = 32


# ── Call Graph Building ─────────────────────────────────────────────────

HEADER_RE = re.compile(r"^\s*\*\s*([A-Za-z_-]+):\s*(.*?)\s*$")


def parse_decompile_header(path: Path) -> Dict[str, Any]:
    """Parse a decompile/*.c file header to extract function metadata."""
    text = path.read_text(encoding="utf-8", errors="replace")
    header: Dict[str, Any] = {"path": str(path)}
    in_header = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "/*":
            in_header = True
            continue
        if in_header and stripped == "*/":
            break
        if in_header:
            m = HEADER_RE.match(line)
            if m:
                key = m.group(1).lower().replace("-", "_")
                val = m.group(2).strip()
                if key in ("callers", "callees"):
                    header[key] = [a.strip() for a in val.split(",") if a.strip()]
                else:
                    header[key] = val
    return header


def build_call_graph(export_dir: str) -> Tuple[Dict[str, Dict], Dict[str, str], Dict[str, str], Dict[str, str]]:
    """Build call graph from decompile/*.c headers.

    Returns:
        addr_to_info: {addr: {name, callers, callees, path}}
        addr_to_name: {addr: name}
        name_to_addrs: {name: [addr, ...]}
        import_addrs: {addr: name} (imported/libc functions)
    """
    decompile_dir = Path(export_dir) / "decompile"
    if not decompile_dir.exists():
        print(f"ERROR: decompile directory not found: {decompile_dir}")
        sys.exit(1)

    addr_to_info: Dict[str, Dict] = {}
    addr_to_name: Dict[str, str] = {}
    name_to_addrs: Dict[str, List[str]] = {}

    for path in sorted(decompile_dir.glob("*.c")):
        info = parse_decompile_header(path)
        addr = info.get("func_address", "").lower()
        name = info.get("func_name", "")
        if not addr or not name:
            continue

        callers = {a.lower() for a in info.get("callers", []) if a}
        callees = {a.lower() for a in info.get("callees", []) if a}

        addr_to_info.setdefault(addr, {
            "name": name,
            "callers": set(),
            "callees": set(),
            "path": str(path),
        })
        addr_to_info[addr]["callers"] |= callers
        addr_to_info[addr]["callees"] |= callees
        addr_to_name[addr] = name
        name_to_addrs.setdefault(name, []).append(addr)

    # Load imports as valid address references
    import_addrs: Dict[str, str] = {}
    imports_path = Path(export_dir) / "imports.txt"
    if imports_path.exists():
        for line in imports_path.read_text().splitlines():
            if ":" in line and not line.startswith("#"):
                parts = line.split(":", 1)
                addr = parts[0].strip().lower()
                name = parts[1].strip()
                if addr:
                    import_addrs[addr] = name
                    # Add import addresses as leaf nodes (no callees)
                    if addr not in addr_to_info:
                        addr_to_info[addr] = {
                            "name": name,
                            "callers": set(),
                            "callees": set(),
                            "path": "",
                        }
                        addr_to_name[addr] = name
                        name_to_addrs.setdefault(name, []).append(addr)

    return addr_to_info, addr_to_name, name_to_addrs, import_addrs


def resolve_addr(name: str, name_to_addrs: Dict[str, List[str]]) -> str:
    """Resolve a function name to its address."""
    addrs = name_to_addrs.get(name, [])
    return addrs[0] if addrs else ""


def resolve_name(addr: str, addr_to_name: Dict[str, str]) -> str:
    """Resolve an address to a function name."""
    return addr_to_name.get(addr.lower(), addr)


# ── BFS Path Discovery ──────────────────────────────────────────────────

def find_paths(
    start_addr: str,
    target_addr: str,
    callees: Dict[str, Set[str]],
    max_paths: int = DEFAULT_MAX_PATHS_PER_SINK,
    max_depth: int = DEFAULT_MAX_PATH_DEPTH,
    allowed_nodes: Set[str] | None = None,
) -> List[List[str]]:
    """BFS from start_addr to target_addr through callee edges.

    ``allowed_nodes`` can restrict traversal to the reverse-reachable subgraph
    for the target.  This avoids exploring branches that cannot reach the sink.
    """
    if start_addr == target_addr:
        return [[start_addr]]
    paths: List[List[str]] = []
    queue = deque([[start_addr]])
    while queue and len(paths) < max_paths:
        path = queue.popleft()
        if len(path) >= max_depth:
            continue
        current = path[-1]
        for neighbor in sorted(callees.get(current, [])):
            if allowed_nodes is not None and neighbor not in allowed_nodes:
                continue
            if neighbor in path:
                continue
            new_path = path + [neighbor]
            if neighbor == target_addr:
                paths.append(new_path)
                if len(paths) >= max_paths:
                    break
            else:
                queue.append(new_path)
    return paths


def build_reverse_call_graph(callees: Dict[str, Set[str]]) -> Dict[str, Set[str]]:
    """Build a callee-to-callers map once for all sink reachability queries."""
    callers: Dict[str, Set[str]] = defaultdict(set)
    for caller, targets in callees.items():
        for target in targets:
            callers[target].add(caller)
    return callers


def reverse_reachable_nodes(target_addr: str, callers: Dict[str, Set[str]]) -> Set[str]:
    """Return nodes that can reach target_addr using a reverse call graph."""
    reachable = {target_addr}
    queue = deque([target_addr])
    while queue:
        current = queue.popleft()
        for caller in callers.get(current, set()):
            if caller in reachable:
                continue
            reachable.add(caller)
            queue.append(caller)
    return reachable


# ── Semantic Relevance Labeling ─────────────────────────────────────────

def classify_function(name: str, entry: str = "", sink: str = "", on_path: bool = False) -> Tuple[str, str, str]:
    """Classify a function as non_stub or stub (merged Agent3.1 logic)."""
    lowered = name.lower().strip()
    if not name:
        return "stub", "Empty name carries no semantics.", "unknown"
    if name == entry:
        return "non_stub", "Entry function controls source-to-sink reachability.", "entry"
    if name == sink:
        if lowered in RUNTIME_FUNCTIONS:
            return "non_stub", "Sink function is the endpoint.", "sink"
        return "non_stub", "Sink endpoint must remain reachable.", "sink"
    if any(kw in lowered for kw in NON_STUB_KEYWORDS):
        return "non_stub", "Name indicates source-to-sink parsing, dispatch, or state semantics.", "semantic_helper"
    if any(kw in lowered for kw in STATEFUL_OR_SIDE_EFFECT_KEYWORDS):
        return "non_stub", "Name indicates state or side-effect semantics; preserve unless a later evidence gate allows stubbing.", "state_or_side_effect_helper"
    if on_path:
        return "non_stub", "On entry-to-sink path; stubbing could change dataflow.", "path_function"
    if any(kw in lowered for kw in SAFE_STUB_KEYWORDS):
        return "stub", "Off-path low-risk logging/timing support.", "environment_or_cleanup"
    if lowered in RUNTIME_FUNCTIONS:
        return "stub", "Runtime/library helper.", "runtime"
    return "stub", "No semantic indicator found; stub-aggressive policy.", "support"


# ── Coverage-Aware Candidate Selection ───────────────────────────────────

SELECTION_DANGER_SCORE = {"critical": 24, "high": 16, "medium": 8, "low": 0}
SELECTION_CATEGORY_SCORE = {
    "execution": 100,
    "firmware_wrapper_sink": 92,
    "config_state": 84,
    "network": 76,
    "file_access": 70,
    "format_string": 66,
    "memory": 62,
    "auth_decision": 58,
    "output": 48,
    "allocation": 36,
    "unknown": 20,
}


def _slice_entry_key(slice_item: Dict[str, Any]) -> str:
    metadata = slice_item.get("candidate_metadata") if isinstance(slice_item.get("candidate_metadata"), dict) else {}
    address = str(metadata.get("entry_address") or "").strip().lower()
    return address or str(slice_item.get("entry") or "").strip().lower()


def _slice_vulnerability_classes(slice_item: Dict[str, Any]) -> Tuple[str, ...]:
    metadata = slice_item.get("candidate_metadata") if isinstance(slice_item.get("candidate_metadata"), dict) else {}
    classes = [str(value) for value in metadata.get("vulnerability_classes") or [] if str(value).strip()]
    if not classes:
        category = str(metadata.get("sink_category") or "unknown").strip()
        classes = [category or "unknown"]
    return tuple(sorted(set(classes)))


def score_slice_candidate(slice_item: Dict[str, Any]) -> float:
    """Score binary-supported path utility without relying on entry symbol names."""
    metadata = slice_item.get("candidate_metadata") if isinstance(slice_item.get("candidate_metadata"), dict) else {}
    category = str(metadata.get("sink_category") or "unknown").lower()
    danger = str(metadata.get("sink_danger_level") or "low").lower()
    receiver = str(metadata.get("entry_receiver") or "").lower()
    reason = str(metadata.get("entry_reason") or "").lower()
    externally_reachable = bool(receiver and receiver not in {"internal", "unknown"}) or any(
        token in reason for token in ("external", "request", "protocol", "socket", "http", "cgi")
    )
    path_length = len(slice_item.get("path") or [])
    score = float(SELECTION_CATEGORY_SCORE.get(category, SELECTION_CATEGORY_SCORE["unknown"]))
    score += float(SELECTION_DANGER_SCORE.get(danger, 0))
    score += 20.0 if externally_reachable else 0.0
    score += 10.0 if slice_item.get("call_edges") else 0.0
    score -= 35.0 if metadata.get("entry_low_priority") else 0.0
    score -= min(30.0, max(0, path_length - 2) * 2.0)
    return score


def _path_edge_set(slice_item: Dict[str, Any]) -> Set[Tuple[str, str]]:
    edges = set()
    for edge in slice_item.get("call_edges") or []:
        if not isinstance(edge, dict):
            continue
        caller = str(edge.get("caller_addr") or edge.get("caller") or "").lower()
        callee = str(edge.get("callee_addr") or edge.get("callee") or "").lower()
        if caller and callee:
            edges.add((caller, callee))
    return edges


def select_slices_coverage_aware(
    candidates: List[Dict[str, Any]], max_slices: int
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Select bounded slices by entry coverage, class diversity, then utility.

    The selector is traversal-order independent.  It first preserves the best
    path for every reachable entry, then expands unseen vulnerability classes
    per entry, and finally uses a diminishing-return score to fill the budget.
    """
    if not candidates:
        return [], {
            "selection_policy": "coverage_diversity_quality",
            "eligible_entry_count": 0,
            "selected_entry_count": 0,
            "entry_coverage_rate": 0.0,
            "candidates_discovered": 0,
            "slices_selected": 0,
        }

    limit = len(candidates) if int(max_slices) <= 0 else min(len(candidates), max(1, int(max_slices)))
    indexed = list(enumerate(candidates))
    base_scores = {idx: score_slice_candidate(item) for idx, item in indexed}
    pools: Dict[str, List[int]] = defaultdict(list)
    for idx, item in indexed:
        pools[_slice_entry_key(item)].append(idx)
    for entry_key in pools:
        pools[entry_key].sort(
            key=lambda idx: (
                -base_scores[idx],
                len(candidates[idx].get("path") or []),
                str(candidates[idx].get("sink") or ""),
                tuple(candidates[idx].get("path") or []),
            )
        )

    selected_indices: List[int] = []
    selected_set: Set[int] = set()
    selection_stage: Dict[int, str] = {}
    selected_classes: Dict[str, Set[str]] = defaultdict(set)
    entry_counts: Counter = Counter()
    entry_class_counts: Counter = Counter()
    edge_sets = {idx: _path_edge_set(item) for idx, item in indexed}

    def candidate_similarity(left_idx: int, right_idx: int) -> float:
        left_edges = edge_sets[left_idx]
        right_edges = edge_sets[right_idx]
        union = left_edges | right_edges
        return len(left_edges & right_edges) / len(union) if union else 0.0

    def choose(idx: int, stage: str) -> None:
        selected_indices.append(idx)
        selected_set.add(idx)
        selection_stage[idx] = stage
        entry_key = _slice_entry_key(candidates[idx])
        entry_counts[entry_key] += 1
        classes = _slice_vulnerability_classes(candidates[idx])
        selected_classes[entry_key].update(classes)
        for vuln_class in classes:
            entry_class_counts[(entry_key, vuln_class)] += 1

    # Coverage is lexicographically first; if the budget is smaller than the
    # number of reachable entries, entries with the strongest best path win.
    entry_order = sorted(
        pools,
        key=lambda entry_key: (
            -base_scores[pools[entry_key][0]],
            entry_key,
        ),
    )
    for entry_key in entry_order:
        if len(selected_indices) >= limit:
            break
        choose(pools[entry_key][0], "entry_coverage")

    # Round-robin class expansion prevents one entry's repeated libc paths
    # from consuming the budget before other vulnerability surfaces appear.
    progress = True
    while len(selected_indices) < limit and progress:
        progress = False
        for entry_key in entry_order:
            unseen = [
                idx
                for idx in pools[entry_key]
                if idx not in selected_set
                and not set(_slice_vulnerability_classes(candidates[idx])).issubset(selected_classes[entry_key])
            ]
            if not unseen:
                continue
            choose(unseen[0], "class_diversity")
            progress = True
            if len(selected_indices) >= limit:
                break

    # Remaining capacity uses normalized path utility with diminishing returns
    # for repeated entries/classes and highly overlapping call-edge sets.
    remaining = [idx for idx, _ in indexed if idx not in selected_set]
    max_similarity = {
        idx: max((candidate_similarity(idx, chosen_idx) for chosen_idx in selected_indices), default=0.0)
        for idx in remaining
    }
    while len(selected_indices) < limit:
        remaining = [idx for idx, _ in indexed if idx not in selected_set]
        if not remaining:
            break

        def marginal_score(idx: int) -> Tuple[float, float, str, Tuple[str, ...]]:
            item = candidates[idx]
            entry_key = _slice_entry_key(item)
            classes = _slice_vulnerability_classes(item)
            class_count = max(
                (entry_class_counts[(entry_key, value)] for value in classes),
                default=0,
            )
            adjusted = (
                base_scores[idx]
                - 14.0 * math.log1p(entry_counts[entry_key])
                - 8.0 * math.log1p(class_count)
                - 24.0 * max_similarity.get(idx, 0.0)
            )
            return adjusted, base_scores[idx], str(item.get("sink") or ""), tuple(item.get("path") or [])

        best_idx = max(remaining, key=marginal_score)
        choose(best_idx, "quality_fill")
        for idx in remaining:
            if idx != best_idx:
                max_similarity[idx] = max(
                    max_similarity.get(idx, 0.0), candidate_similarity(idx, best_idx)
                )

    selected = []
    for rank, idx in enumerate(selected_indices, start=1):
        item = candidates[idx]
        item["slice_id"] = f"slice_{rank:04d}_{item.get('sink', 'sink')}"
        item.setdefault("semantic_relevance", {})["slice_id"] = item["slice_id"]
        item["selection"] = {
            "rank": rank,
            "stage": selection_stage[idx],
            "base_quality_score": round(base_scores[idx], 3),
            "entry_key": _slice_entry_key(item),
            "vulnerability_classes": list(_slice_vulnerability_classes(item)),
        }
        selected.append(item)

    discovered_by_entry = Counter(_slice_entry_key(item) for item in candidates)
    selected_by_entry = Counter(_slice_entry_key(item) for item in selected)
    raw_entry_labels = {
        _slice_entry_key(item): str(item.get("entry") or _slice_entry_key(item))
        for item in candidates
    }
    duplicate_labels = Counter(raw_entry_labels.values())
    entry_labels = {
        entry_key: (
            f"{label}@{entry_key}" if duplicate_labels[label] > 1 else label
        )
        for entry_key, label in raw_entry_labels.items()
    }

    def readable_counts(counts: Counter) -> Dict[str, int]:
        return {
            entry_labels.get(entry_key, entry_key): counts[entry_key]
            for entry_key in sorted(counts, key=lambda key: entry_labels.get(key, key))
        }
    discovered_entry_classes = {
        (entry_key, vuln_class)
        for item in candidates
        for entry_key in [_slice_entry_key(item)]
        for vuln_class in _slice_vulnerability_classes(item)
    }
    selected_entry_classes = {
        (entry_key, vuln_class)
        for item in selected
        for entry_key in [_slice_entry_key(item)]
        for vuln_class in _slice_vulnerability_classes(item)
    }
    summary = {
        "selection_policy": "coverage_diversity_quality",
        "eligible_entry_count": len(discovered_by_entry),
        "selected_entry_count": len(selected_by_entry),
        "entry_coverage_rate": round(len(selected_by_entry) / len(discovered_by_entry), 6),
        "entry_vulnerability_class_pairs_discovered": len(discovered_entry_classes),
        "entry_vulnerability_class_pairs_selected": len(selected_entry_classes),
        "candidates_discovered": len(candidates),
        "slices_selected": len(selected),
        "selected_by_stage": dict(Counter(item["selection"]["stage"] for item in selected)),
        "discovered_by_entry": readable_counts(discovered_by_entry),
        "selected_by_entry": readable_counts(selected_by_entry),
        "dropped_by_entry": {
            entry_labels.get(entry_key, entry_key): discovered_by_entry[entry_key] - selected_by_entry.get(entry_key, 0)
            for entry_key in sorted(discovered_by_entry, key=lambda key: entry_labels.get(key, key))
        },
    }
    return selected, summary


# ── Main ─────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Agent3: Call Graph Slicing")
    parser.add_argument("--entry-points", required=True, help="Path to Agent1 output JSON")
    parser.add_argument("--sink-functions", required=True, help="Path to Agent2 output JSON")
    parser.add_argument("--ida-export-dir", required=True, help="IDA-NO-MCP export directory")
    parser.add_argument("--output-dir", default="./pipeline_output/phase_02", help="Output directory")
    parser.add_argument("--max-slices", type=int, default=0, help="Max slices to output (0 = no limit)")
    parser.add_argument("--max-paths-per-sink", type=int, default=DEFAULT_MAX_PATHS_PER_SINK, help="Max BFS paths retained for each entry-sink pair")
    parser.add_argument("--max-path-depth", type=int, default=DEFAULT_MAX_PATH_DEPTH, help="Max BFS path depth in call graph nodes")
    args = parser.parse_args()
    max_paths_per_sink = max(1, int(args.max_paths_per_sink))
    max_path_depth = max(1, int(args.max_path_depth))

    print("=" * 60)
    print("Agent3: Call Graph Slicing")
    print("=" * 60)

    # Load inputs
    with open(args.entry_points) as f:
        entry_data = json.load(f)
    with open(args.sink_functions) as f:
        sink_data = json.load(f)

    entry_points = entry_data.get("entry_points", [])
    sink_functions = sink_data.get("sink_functions", [])

    print(f"Entry points: {len(entry_points)}")
    print(f"Sink functions: {len(sink_functions)}")
    print(f"Export dir: {args.ida_export_dir}")
    print(f"Max paths per sink: {max_paths_per_sink}")
    print(f"Max path depth: {max_path_depth}")

    # Build call graph
    print("\nBuilding call graph from decompile/*.c headers...")
    addr_to_info, addr_to_name, name_to_addrs, import_addrs = build_call_graph(args.ida_export_dir)
    print(f"Functions in call graph: {len(addr_to_info)} (including {len(import_addrs)} imports)")

    # Build callee map (addr → set of callee addrs)
    callee_map: Dict[str, Set[str]] = {}
    for addr, info in addr_to_info.items():
        callee_map[addr] = set()
        for callee_addr_str in info.get("callees", []):
            c_addr = callee_addr_str.lower()
            if c_addr in addr_to_info:
                callee_map[addr].add(c_addr)
    reverse_caller_map = build_reverse_call_graph(callee_map)

    # Rank entry points
    def entry_rank(e: Dict) -> tuple:
        name = str(e.get("name", "")).lower()
        receiver = str(e.get("receiver", "")).lower()
        recv_score = 2 if any(kw in receiver for kw in RECEIVER_KEYWORDS) else 0
        kw_score = sum(1 for kw in PROTOCOL_KEYWORDS if kw in name)
        shape_score = 3 if name.endswith("cgi_main") else (2 if name.endswith("_main") else (1 if name == "main" else 0))
        priority = 0 if e.get("is_low_priority") else 1
        return (-priority, -recv_score, -kw_score, -shape_score, name)

    # Rank sink functions
    danger_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    category_order = {
        "execution": 10,
        "firmware_wrapper_sink": 9,
        "config_state": 8,
        "network": 7,
        "file_access": 6,
        "format_string": 5,
        "memory": 4,
        "auth_decision": 3,
        "output": 3,
        "allocation": 2,
        "unknown": 0,
    }

    def sink_rank(s: Dict) -> tuple:
        return (
            -danger_order.get(s.get("danger_level", "low"), 0),
            -category_order.get(s.get("category", "unknown"), 0),
            s.get("name", "").lower(),
        )

    ranked_entries = sorted(entry_points, key=entry_rank)
    ranked_sinks = sorted(sink_functions, key=sink_rank)

    # Slice
    slices = []
    seen = set()
    timed_out = []
    skipped = []
    reverse_reachability_cache: Dict[str, Set[str]] = {}

    for ep in ranked_entries:
        ep_name = str(ep.get("name", ""))
        ep_addr = str(ep.get("address", "") or "").strip().lower()

        # Resolve if needed
        if not ep_addr or ep_addr == "0x0":
            ep_addr = resolve_addr(ep_name, name_to_addrs)
        if not ep_addr or ep_addr not in addr_to_info:
            skipped.append({"name": ep_name, "address": ep_addr, "reason": "not in call graph"})
            continue

        for sk in ranked_sinks:
            sk_name = str(sk.get("name", ""))
            sk_addr = str(sk.get("address", "") or sk.get("addr", "") or "").strip().lower()

            if not sk_addr or sk_addr == "unknown":
                sk_addr = resolve_addr(sk_name, name_to_addrs)
            if not sk_addr or sk_addr not in addr_to_info:
                continue

            if sk_addr not in reverse_reachability_cache:
                reverse_reachability_cache[sk_addr] = reverse_reachable_nodes(sk_addr, reverse_caller_map)
            if ep_addr not in reverse_reachability_cache[sk_addr]:
                continue

            print(f"  Slicing: {ep_name} -> {sk_name} ...", end=" ", flush=True)
            paths = find_paths(
                ep_addr,
                sk_addr,
                callee_map,
                max_paths=max_paths_per_sink,
                max_depth=max_path_depth,
                allowed_nodes=reverse_reachability_cache[sk_addr],
            )
            if paths:
                print(f"found {len(paths)} path(s)")
            else:
                print("no path")
                continue

            for path_addrs in paths[:max_paths_per_sink]:
                path_names = [resolve_name(a, addr_to_name) for a in path_addrs]
                key = (ep_name, sk_name, tuple(path_names))
                if key in seen:
                    continue
                seen.add(key)

                path_nodes = []
                for i, (a, n) in enumerate(zip(path_addrs, path_names)):
                    role = "entry" if i == 0 else ("sink" if i == len(path_addrs) - 1 else "intermediate")
                    path_nodes.append({"index": i, "name": n, "addr": a, "role": role})

                call_edges = []
                for i in range(len(path_nodes) - 1):
                    call_edges.append({
                        "caller": path_nodes[i]["name"],
                        "caller_addr": path_nodes[i]["addr"],
                        "callee": path_nodes[i + 1]["name"],
                        "callee_addr": path_nodes[i + 1]["addr"],
                    })

                # Semantic relevance for path functions
                path_set = set(path_names)
                functions = []
                for fn in path_names:
                    label, reason, role = classify_function(fn, ep_name, sk_name, on_path=(fn in path_set))
                    role_str = role
                    if fn == ep_name:
                        role_str = "entry"
                    elif fn == sk_name:
                        role_str = "sink"
                    functions.append({"name": fn, "label": label, "reason": reason, "role": role_str})

                candidate_id = f"candidate_{len(slices) + 1:06d}_{sk_name}"
                slice_item = {
                    "entry": ep_name,
                    "sink": sk_name,
                    "path": path_names,
                    "path_nodes": path_nodes,
                    "call_edges": call_edges,
                    "source_to_sink_contract": {
                        "model": "agent3_full_call_path_v3",
                        "entry_function": ep_name,
                        "sink_function": sk_name,
                        "path_complete": True,
                        "path": path_names,
                        "path_nodes": path_nodes,
                        "required_path_functions": [n for n in path_names if n.lower() not in RUNTIME_FUNCTIONS and n != sk_name],
                        "required_call_edges": call_edges,
                    },
                    "semantic_relevance": {
                        "slice_id": candidate_id,
                        "entry": ep_name,
                        "sink": sk_name,
                        "functions": functions,
                        "non_stub_functions": [f["name"] for f in functions if f["label"] == "non_stub"],
                        "stub_functions": [f["name"] for f in functions if f["label"] == "stub"],
                    },
                    "candidate_metadata": {
                        "candidate_id": candidate_id,
                        "entry_address": ep_addr,
                        "entry_receiver": ep.get("receiver", ""),
                        "entry_reason": ep.get("reason", ""),
                        "entry_low_priority": bool(ep.get("is_low_priority")),
                        "sink_address": sk_addr,
                        "sink_category": sk.get("category", "unknown"),
                        "sink_danger_level": sk.get("danger_level", "low"),
                        "vulnerability_classes": sk.get("vulnerability_classes", []),
                    },
                }
                slice_item["source_to_sink_contract"] = build_semantic_contract(
                    slice_item,
                    {str(ep.get("name")): ep},
                    {str(sk.get("name")): sk},
                )
                slices.append(slice_item)

    discovered_slices = slices
    slices, selection_summary = select_slices_coverage_aware(discovered_slices, args.max_slices)
    print(
        "\nCoverage-aware selection: "
        f"{len(slices)}/{len(discovered_slices)} slices, "
        f"{selection_summary['selected_entry_count']}/{selection_summary['eligible_entry_count']} entries"
    )

    # Build output
    semantic_contracts = [
        s["source_to_sink_contract"]
        for s in slices
        if isinstance(s.get("source_to_sink_contract"), dict)
    ]

    result = {
        "status": "success" if slices else "failed",
        "slices": slices,
        "semantic_contracts": semantic_contracts,
        "semantic_validations": [
            s["semantic_relevance"] for s in slices
        ],
        "total_slices_found": len(slices),
        "total_candidates_discovered": len(discovered_slices),
        "selection_summary": selection_summary,
        "timed_out_roots": timed_out,
        "skipped_roots": skipped,
        "slicing_config": {
            "max_paths_per_sink": max_paths_per_sink,
            "max_path_depth": max_path_depth,
            "max_slices": args.max_slices,
            "selection_policy": "coverage_diversity_quality",
        },
    }

    # Write output
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    agent_dir = output_dir / "agent3_call_graph_slicer"
    agent_dir.mkdir(exist_ok=True)

    out_path = agent_dir / "agent3_call_graph_slicer_output.json"
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nOutput: {out_path}")
    print(f"Slices: {len(slices)}")

    # Also save prompt (input summary)
    prompt = {
        "task": "Phase 2 — Call graph slicing",
        "entry_points_count": len(entry_points),
        "sink_functions_count": len(sink_functions),
        "call_graph_size": len(addr_to_info),
    }
    prompt_path = agent_dir / "agent3_call_graph_slicer_prompt.txt"
    prompt_path.write_text(json.dumps(prompt, indent=2), encoding="utf-8")

    print("Done.")


if __name__ == "__main__":
    main()
