from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from symbolic_contracts import (
    EQUIVALENCE_STATUSES,
    apply_symbolic_equivalence_results,
    run_symbolic_equivalence_gate,
)


FIDELITY_RANK = {
    "failed": 0,
    "semantic_gap_target": 1,
    "real_with_campaign_warnings": 2,
    "real_with_dependency_stubs": 3,
    "real_no_stubs": 4,
}

CAMPAIGN_FIDELITY = {
    "real_no_stubs",
    "real_with_dependency_stubs",
    "real_with_campaign_warnings",
}

STALE_RECONSTRUCTION_REASON_PREFIXES = (
    "Reconstruction fidelity violations:",
    "Reconstruction fidelity gate failed.",
    "Reconstruction fidelity is ",
    "Source-to-sink contract is incomplete.",
    "Reconstruction reported semantic stubs:",
    "Critical semantic stubs remain on a campaign-blocking path:",
)

RECONSTRUCTION_FIDELITY_KEYS = {
    "control_flow_preserved",
    "definite_assignment_passed",
    "cleanup_state_preserved",
    "callsite_parity_preserved",
    "argument_count_parity",
    "literal_parity_preserved",
}

RESOURCE_CLEANUP_CALLS = {
    "free",
    "close",
    "fclose",
    "closedir",
    "sobj_del",
    "destroy",
    "delete",
    "release",
    "cleanup",
}

LABEL_DEFINITION_RE = re.compile(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:\s*(?:/\*.*?\*/\s*)?(?=$|[^\n])")
GOTO_RE = re.compile(r"\bgoto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
BLOCK_TERMINATOR_RE = re.compile(r"\b(?:goto\s+[A-Za-z_][A-Za-z0-9_]*|return\b[^;]*|break\s*)\s*;")

CRITICAL_ROLES = {"entry", "sink", "path_function", "semantic_helper", "intermediate"}
MODEL_KEYWORDS = {
    "env",
    "getenv",
    "stdin",
    "socket",
    "recv",
    "read",
    "nvram",
    "uci",
    "ubus",
    "config",
}


def _now() -> str:
    return datetime.now().isoformat()


def _names(items: Iterable[Any]) -> List[str]:
    names: List[str] = []
    for item in items or []:
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("function") or "").strip()
        else:
            name = str(item or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def _contract_id(entry: str, sink: str, path: List[str]) -> str:
    raw = "\x1f".join([entry, sink, *path]).encode("utf-8", errors="replace")
    return "contract_" + hashlib.sha1(raw).hexdigest()[:12]


def infer_input_channel(entry: Dict[str, Any], slice_item: Dict[str, Any]) -> Dict[str, Any]:
    """Infer a conservative host input abstraction from entry metadata."""
    receiver = str(entry.get("receiver") or "").lower()
    entry_name = str(entry.get("name") or slice_item.get("entry") or "").lower()
    reason = str(entry.get("reason") or "").lower()
    text = " ".join([receiver, entry_name, reason])

    if any(k in text for k in ("http", "cgi", "soap", "hnap", "request")):
        kind = "http_like_environment"
        delivery = ["envp", "stdin", "socket_shim"]
    elif any(k in text for k in ("socket", "recv", "network")):
        kind = "socket_buffer"
        delivery = ["socket_shim"]
    elif any(k in text for k in ("file", "filesystem", "fread", "read")):
        kind = "file_or_stdin"
        delivery = ["argv_path", "stdin"]
    elif any(k in text for k in ("env", "getenv")):
        kind = "environment"
        delivery = ["envp"]
    else:
        kind = "unknown_external_input"
        delivery = ["bytes"]

    return {
        "kind": kind,
        "delivery": delivery,
        "evidence": {
            "receiver": entry.get("receiver", ""),
            "entry_reason": entry.get("reason", ""),
        },
    }


def build_semantic_contract(
    slice_item: Dict[str, Any],
    entries_by_name: Optional[Dict[str, Dict[str, Any]]] = None,
    sinks_by_name: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Convert an Agent3 slice into the paper's semantic contract tuple.

    Contract shape:
        <entry, sink, call_path, semantic_obligations, input_channel>
    """
    entry_name = str(slice_item.get("entry") or "").strip()
    sink_name = str(slice_item.get("sink") or "").strip()
    path = _names(slice_item.get("path") or [])
    entry = (entries_by_name or {}).get(entry_name, {"name": entry_name})
    sink = (sinks_by_name or {}).get(sink_name, {"name": sink_name})

    semantic = slice_item.get("semantic_relevance") or {}
    semantic_functions = semantic.get("functions") or []
    if not semantic_functions:
        semantic_functions = [
            {"name": name, "label": "non_stub", "role": "path_function", "reason": "On selected call path."}
            for name in path
        ]

    obligations: List[Dict[str, Any]] = []
    seen = set()
    for fn in semantic_functions:
        name = str(fn.get("name") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        role = str(fn.get("role") or "").strip() or "support"
        label = str(fn.get("label") or "").strip()
        lowered = name.lower()
        if role in {"entry", "sink"} or label == "non_stub" or role in CRITICAL_ROLES:
            obligation = "preserve"
        elif any(k in lowered for k in MODEL_KEYWORDS):
            obligation = "model"
        else:
            obligation = "safely_stub"
        obligations.append(
            {
                "function": name,
                "role": role,
                "obligation": obligation,
                "reason": fn.get("reason", ""),
                "evidence": {
                    "source": "agent3.semantic_relevance",
                    "label": label,
                    "on_call_path": name in path,
                },
            }
        )

    required_edges = slice_item.get("call_edges") or []
    symbolic_refs = [
        item
        for item in (slice_item.get("symbolic_path_contract_refs") or [])
        if isinstance(item, (str, dict))
    ]
    contract = {
        "contract_id": _contract_id(entry_name, sink_name, path),
        "entry": entry,
        "sink": sink,
        "call_path": path,
        "required_call_edges": required_edges,
        "semantic_obligations": obligations,
        "symbolic_path_contract_refs": symbolic_refs,
        "symbolic_path_obligations": [
            {
                "function": obligation["function"],
                "status": "not_generated",
                "required": True,
            }
            for obligation in obligations
            if obligation.get("obligation") in {"preserve", "model"}
        ],
        "input_channel": infer_input_channel(entry, slice_item),
        "binary_evidence": {
            "entry": {
                "name": entry_name,
                "address": entry.get("address", ""),
                "reason": entry.get("reason", ""),
                "receiver": entry.get("receiver", ""),
            },
            "sink": {
                "name": sink_name,
                "address": sink.get("address") or sink.get("addr", ""),
                "category": sink.get("category", ""),
                "danger_level": sink.get("danger_level", ""),
                "vulnerability_classes": sink.get("vulnerability_classes", []),
                "observation_policy": sink.get("observation_policy", ""),
                "evidence_requirements": sink.get("evidence_requirements", []),
                "harness_guidance": sink.get("harness_guidance", []),
                "seed_tags": sink.get("seed_tags", []),
                "wrapped_sink": sink.get("wrapped_sink", ""),
            },
            "path_nodes": slice_item.get("path_nodes", []),
        },
        "quality": {
            "fidelity": "semantic_gap_target",
            "campaign_eligible": False,
            "source_to_sink_complete": False,
            "bounded_semantic_equivalence": "not_generated",
            "verified_symbolic_paths": [],
            "unverified_symbolic_paths": [],
            "gate_status": "pending_reconstruction",
            "reasons": [],
        },
        "created_at": _now(),
    }

    legacy = slice_item.get("source_to_sink_contract")
    if isinstance(legacy, dict):
        contract["legacy_source_to_sink_contract"] = legacy
    return contract


def build_contracts_from_state(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    outputs = state.get("agent_outputs") or {}
    agent1 = ((outputs.get("agent1_entry_identifier") or {}).get("output") or {})
    agent2 = ((outputs.get("agent2_sink_identifier") or {}).get("output") or {})
    agent3 = ((outputs.get("agent3_call_graph_slicer") or {}).get("output") or {})
    entries = {
        str(e.get("name") or ""): e
        for e in agent1.get("entry_points", [])
        if isinstance(e, dict) and e.get("name")
    }
    sinks = {
        str(s.get("name") or ""): s
        for s in agent2.get("sink_functions", [])
        if isinstance(s, dict) and s.get("name")
    }
    return [
        build_semantic_contract(slice_item, entries, sinks)
        for slice_item in agent3.get("slices", [])
        if isinstance(slice_item, dict)
    ]


def merge_semantic_enrichments(state: Dict[str, Any], output: Dict[str, Any]) -> Dict[str, Any]:
    """Merge LLM semantic enrichments into existing BFS-derived contracts.

    BFS remains authoritative for call paths and required call edges. LLM
    enrichments can add contract-local semantic annotations, but cannot create
    new contracts or change required_call_edges.
    """
    enrichments = output.get("semantic_enrichments") if isinstance(output, dict) else []
    if not isinstance(enrichments, list):
        enrichments = []

    contracts = [c for c in state.get("semantic_contracts") or [] if isinstance(c, dict)]
    by_id = {str(c.get("contract_id") or ""): c for c in contracts if c.get("contract_id")}
    summary = {
        "received": len(enrichments),
        "merged": 0,
        "ignored": 0,
        "obligation_patches": 0,
        "risk_flags": 0,
        "ranked": 0,
        "recommended": 0,
        "top_k_contract_ids": [],
    }
    allowed_obligations = {"preserve", "model", "safely_stub"}

    for enrichment in enrichments:
        if not isinstance(enrichment, dict):
            summary["ignored"] += 1
            continue
        cid = str(enrichment.get("contract_id") or "")
        contract = by_id.get(cid)
        if not contract:
            summary["ignored"] += 1
            continue

        evidence = [str(e) for e in enrichment.get("evidence") or [] if str(e).strip()]
        stored = {
            k: enrichment.get(k)
            for k in (
                "confidence",
                "function_roles",
                "input_dependency_hypothesis",
                "state_dependencies",
                "dispatch_hints",
                "suggested_edges",
                "risk_flags",
                "evidence",
            )
            if k in enrichment
        }
        contract["semantic_enrichment"] = stored

        for field in ("input_dependency_hypothesis", "state_dependencies", "dispatch_hints", "suggested_edges"):
            value = enrichment.get(field)
            if value not in (None, "", [], {}):
                contract[field] = value

        flags = [str(f) for f in enrichment.get("risk_flags") or [] if str(f).strip()]
        if flags:
            existing = contract.setdefault("risk_flags", [])
            for flag in flags:
                if flag not in existing:
                    existing.append(flag)
            summary["risk_flags"] += len(flags)
            quality = contract.setdefault("quality", {})
            reasons = quality.setdefault("reasons", [])
            for flag in flags:
                reason = f"LLM semantic analyst risk flag: {flag}"
                if reason not in reasons:
                    reasons.append(reason)

        existing_obligations = {
            str(o.get("function") or ""): o
            for o in contract.setdefault("semantic_obligations", [])
            if isinstance(o, dict) and o.get("function")
        }
        patches = enrichment.get("semantic_obligations_patch") or []
        if isinstance(patches, list):
            for patch in patches:
                if not isinstance(patch, dict):
                    continue
                function = str(patch.get("function") or "").strip()
                obligation = str(patch.get("obligation") or "").strip()
                role = str(patch.get("role") or "semantic_helper").strip()
                reason = str(patch.get("reason") or "").strip()
                patch_evidence = patch.get("evidence")
                has_evidence = bool(evidence or patch_evidence or reason)
                if not function or obligation not in allowed_obligations or not has_evidence:
                    continue
                target = existing_obligations.get(function)
                evidence_obj = {
                    "source": "agent35.semantic_analyst",
                    "label": "llm_enriched",
                    "on_call_path": function in (contract.get("call_path") or []),
                    "evidence": patch_evidence or evidence[:3],
                }
                if target:
                    target["role"] = role or target.get("role", "semantic_helper")
                    target["obligation"] = obligation
                    target["reason"] = reason or target.get("reason", "")
                    target["evidence"] = evidence_obj
                else:
                    contract["semantic_obligations"].append(
                        {
                            "function": function,
                            "role": role,
                            "obligation": obligation,
                            "reason": reason,
                            "evidence": evidence_obj,
                        }
                    )
                    existing_obligations[function] = contract["semantic_obligations"][-1]
                summary["obligation_patches"] += 1

        summary["merged"] += 1

    rankings = output.get("candidate_rankings") if isinstance(output, dict) else []
    if not isinstance(rankings, list):
        rankings = []
    merged_rankings: List[Dict[str, Any]] = []
    for ranking in rankings:
        if not isinstance(ranking, dict):
            summary["ignored"] += 1
            continue
        cid = str(ranking.get("contract_id") or "")
        contract = by_id.get(cid)
        if not contract:
            summary["ignored"] += 1
            continue
        try:
            score = int(ranking.get("score", 0))
        except (TypeError, ValueError):
            score = 0
        score = max(0, min(100, score))
        try:
            rank = int(ranking.get("rank", 0))
        except (TypeError, ValueError):
            rank = 0
        label = str(ranking.get("vulnerability_likelihood") or "").lower()
        if label not in {"high", "medium", "low"}:
            label = "low"
        positive = [str(e) for e in ranking.get("positive_evidence") or [] if str(e).strip()]
        negative = [str(e) for e in ranking.get("negative_evidence") or [] if str(e).strip()]
        missing = [str(e) for e in ranking.get("missing_evidence") or [] if str(e).strip()]
        likelihood = {
            "rank": rank,
            "score": score,
            "label": label,
            "primary_reason": str(ranking.get("primary_reason") or ""),
            "positive_evidence": positive,
            "negative_evidence": negative,
            "missing_evidence": missing,
            "recommended_for_reconstruction": bool(ranking.get("recommended_for_reconstruction")),
        }
        contract["vulnerability_likelihood"] = likelihood
        summary["ranked"] += 1
        if likelihood["recommended_for_reconstruction"]:
            summary["recommended"] += 1
        merged_rankings.append({"contract_id": cid, **likelihood})

    merged_rankings.sort(
        key=lambda item: (
            int(item.get("rank") or 10**9) if int(item.get("rank") or 0) > 0 else 10**9,
            -int(item.get("score") or 0),
            str(item.get("contract_id") or ""),
        )
    )
    top_ids = [
        str(item["contract_id"])
        for item in merged_rankings
        if item.get("recommended_for_reconstruction")
    ]
    if not top_ids:
        top_ids = [str(item["contract_id"]) for item in merged_rankings]
    if isinstance(output.get("top_k_contract_ids"), list):
        requested = [str(cid) for cid in output.get("top_k_contract_ids") or [] if str(cid) in by_id]
        if requested:
            seen_top = set()
            top_ids = [cid for cid in requested if not (cid in seen_top or seen_top.add(cid))]
    summary["top_k_contract_ids"] = top_ids
    output["top_k_contract_ids"] = top_ids
    output["candidate_rankings"] = merged_rankings
    output["semantic_enrichment_summary"] = summary
    return summary


def gate_result(
    gate: str,
    status: str,
    contract_id: str = "",
    reasons: Optional[List[str]] = None,
    evidence: Optional[Dict[str, Any]] = None,
    blocking_findings: Optional[List[Dict[str, Any]]] = None,
    diagnostic_findings: Optional[List[Dict[str, Any]]] = None,
    failure_domain: str = "",
) -> Dict[str, Any]:
    blocking = blocking_findings or []
    return {
        "gate": gate,
        "status": status,
        "contract_id": contract_id,
        "reasons": reasons or [],
        "evidence": evidence or {},
        "blocking_findings": blocking,
        "diagnostic_findings": diagnostic_findings or [],
        "failure_domain": failure_domain or gate,
        "primary_failure_code": str(blocking[0].get("code") or "") if blocking else "",
        "active": True,
        "checked_at": _now(),
    }


def _gate_finding(
    code: str,
    message: str,
    owner_agent: str,
    repairable_by_current_agent: bool,
    evidence_refs: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "owner_agent": owner_agent,
        "repairable_by_current_agent": bool(repairable_by_current_agent),
        "evidence_refs": evidence_refs or [],
    }


def run_discovery_gate(state: Dict[str, Any]) -> Dict[str, Any]:
    outputs = state.get("agent_outputs") or {}
    entries = ((outputs.get("agent1_entry_identifier") or {}).get("output") or {}).get("entry_points", [])
    sinks = ((outputs.get("agent2_sink_identifier") or {}).get("output") or {}).get("sink_functions", [])
    reasons: List[str] = []
    if not entries:
        reasons.append("No binary-supported entry points were produced.")
    if not sinks:
        reasons.append("No binary-supported sink functions were produced.")
    return gate_result(
        "discovery",
        "pass" if not reasons else "fail",
        reasons=reasons,
        evidence={"entry_count": len(entries or []), "sink_count": len(sinks or [])},
    )


def run_slicing_gate(state: Dict[str, Any]) -> Dict[str, Any]:
    contracts = state.get("semantic_contracts") or []
    reasons: List[str] = []
    if not contracts:
        reasons.append("No entry-to-sink semantic contracts were built from slices.")
    incoherent = []
    for contract in contracts:
        path = contract.get("call_path") or []
        obligations = contract.get("semantic_obligations") or []
        preserve = [o for o in obligations if o.get("obligation") == "preserve"]
        sink = contract.get("sink") if isinstance(contract.get("sink"), dict) else {}
        evidence = contract.get("binary_evidence") if isinstance(contract.get("binary_evidence"), dict) else {}
        evidence_sink = evidence.get("sink") if isinstance(evidence.get("sink"), dict) else {}
        entry_name = _names([contract.get("entry")])[0] if _names([contract.get("entry")]) else ""
        sink_name = _names([contract.get("sink")])[0] if _names([contract.get("sink")]) else ""
        entry_is_wrapper_sink = (
            len(path) == 1
            and entry_name
            and sink_name
            and entry_name == sink_name
            and (
                sink.get("category") == "firmware_wrapper_sink"
                or evidence_sink.get("category") == "firmware_wrapper_sink"
            )
            and bool(sink.get("wrapped_sink") or evidence_sink.get("wrapped_sink"))
        )
        if len(path) < 2 and not entry_is_wrapper_sink:
            incoherent.append(contract.get("contract_id", "<unknown>"))
        if not preserve:
            incoherent.append(contract.get("contract_id", "<unknown>"))
    if incoherent:
        reasons.append(f"Contracts missing a coherent path or preservation obligation: {', '.join(incoherent)}")
    return gate_result(
        "slicing",
        "pass" if not reasons else "fail",
        reasons=reasons,
        evidence={"contract_count": len(contracts), "incoherent_contracts": incoherent},
    )


def _existing_paths(paths: Iterable[Any]) -> Tuple[List[str], List[str]]:
    existing: List[str] = []
    missing: List[str] = []
    for raw in paths or []:
        path = Path(str(raw)).expanduser()
        if path.exists():
            existing.append(str(path))
        else:
            missing.append(str(raw))
    return existing, missing


def _resolve_reconstruction_source_files(state: Dict[str, Any], output: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve Agent4 source_files against the reconstruction artifact layout.

    Agent4 may emit source_files as basenames even though files are written under
    the phase_04 artifact directory. The evidence gate needs absolute paths
    before running clang and label fidelity checks; otherwise it can produce
    misleading semantic violations from an empty source set.
    """
    originals = [str(raw).strip() for raw in output.get("source_files") or [] if str(raw).strip()]
    output_base_raw = str(output.get("output_dir") or "").strip()
    state_base_raw = str(state.get("output_dir") or "").strip()
    output_base = Path(output_base_raw).expanduser() if output_base_raw else None
    state_base = Path(state_base_raw).expanduser() if state_base_raw else None

    resolved: List[str] = []
    missing: List[str] = []
    ambiguous: List[Dict[str, Any]] = []

    for raw in originals:
        path = Path(raw).expanduser()
        direct_candidates: List[Path] = []
        if path.is_absolute():
            direct_candidates.append(path)
        else:
            for candidate in (
                output_base / path if output_base else None,
                state_base / path if state_base else None,
                state_base / "phase_04" / path if state_base else None,
            ):
                if candidate is not None and candidate not in direct_candidates:
                    direct_candidates.append(candidate)

        matched = False
        for candidate in direct_candidates:
            if candidate.exists() and candidate.is_file():
                resolved.append(str(candidate.resolve()))
                matched = True
                break
        if matched:
            continue

        phase_matches: List[Path] = []
        if not path.is_absolute() and state_base and state_base.exists():
            for phase_dir in sorted(state_base.glob("phase_*"))[:50]:
                if not phase_dir.is_dir():
                    continue
                candidate = phase_dir / path.name
                if candidate.exists() and candidate.is_file():
                    resolved_candidate = candidate.resolve()
                    if resolved_candidate not in phase_matches:
                        phase_matches.append(resolved_candidate)
        if len(phase_matches) == 1:
            resolved.append(str(phase_matches[0]))
        elif len(phase_matches) > 1:
            ambiguous.append({"source_file": raw, "candidates": [str(candidate) for candidate in phase_matches]})
        else:
            missing.append(raw)

    status = "pass"
    if ambiguous:
        status = "ambiguous"
    if missing:
        status = "failed" if status == "pass" else "failed"
    if not originals:
        status = "missing_source_files"

    return {
        "source_files_original": originals,
        "source_files_resolved": resolved,
        "source_files_missing": missing,
        "source_files_ambiguous": ambiguous,
        "source_resolution_status": status,
    }


def _contract_critical_functions(contract: Dict[str, Any]) -> List[str]:
    return [
        str(o.get("function"))
        for o in contract.get("semantic_obligations", [])
        if o.get("obligation") in {"preserve", "model"} and o.get("function")
    ]


def downgrade_contract(
    contract: Dict[str, Any],
    fidelity: str,
    reason: str,
    campaign_eligible: bool = False,
) -> None:
    quality = contract.setdefault("quality", {})
    current = str(quality.get("fidelity") or "real_no_stubs")
    if FIDELITY_RANK.get(fidelity, -1) <= FIDELITY_RANK.get(current, -1):
        quality["fidelity"] = fidelity
    quality["campaign_eligible"] = bool(campaign_eligible)
    quality.setdefault("reasons", []).append(reason)


def _clear_stale_reconstruction_reasons(quality: Dict[str, Any]) -> None:
    reasons = quality.get("reasons")
    if not isinstance(reasons, list):
        return
    quality["reasons"] = [
        reason
        for reason in reasons
        if not any(str(reason).startswith(prefix) for prefix in STALE_RECONSTRUCTION_REASON_PREFIXES)
    ]


def _read_text_best_effort(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def _extract_string_literals(text: str) -> List[str]:
    values: List[str] = []
    for match in re.finditer(r'"((?:\\.|[^"\\])*)"', text):
        value = match.group(1)
        if value and value not in values:
            values.append(value)
    return values


def _extract_concatenated_string_literals(text: str) -> List[str]:
    """Return C string contents after deterministic adjacent-literal folding."""
    matches = list(re.finditer(r'"((?:\\.|[^"\\])*)"', text))
    if not matches:
        return []
    values: List[str] = []
    current = matches[0].group(1)
    previous = matches[0]
    for match in matches[1:]:
        between = text[previous.end():match.start()]
        if re.fullmatch(r"\s*", between):
            current += match.group(1)
        else:
            if current and current not in values:
                values.append(current)
            current = match.group(1)
        previous = match
    if current and current not in values:
        values.append(current)
    for value in _extract_string_literals(text):
        if value not in values:
            values.append(value)
    return values


def _count_named_calls(text: str, names: Iterable[str]) -> Dict[str, int]:
    masked = _mask_c_comments_and_strings(text)
    counts: Dict[str, int] = {}
    for name in names:
        symbol = str(name or "").strip()
        if not symbol:
            continue
        counts[symbol] = len(re.findall(rf"(?<![A-Za-z0-9_]){re.escape(symbol)}\s*\(", masked))
    return counts


def _source_reference_paths(output: Dict[str, Any]) -> List[str]:
    refs: List[str] = []
    for key in ("reconstruction_source_refs", "decompile_files"):
        for item in output.get(key) or []:
            path = item.get("path") if isinstance(item, dict) else item
            if path:
                refs.append(str(path))
    return list(dict.fromkeys(refs))


def _interesting_call_names(output: Dict[str, Any]) -> List[str]:
    names: List[str] = []
    for group in output.get("slice_groups") or []:
        if isinstance(group, dict):
            names.extend(_names(group.get("path") or []))
            names.extend(_names([group.get("sink")]))
    selected = output.get("selected_contract") if isinstance(output.get("selected_contract"), dict) else {}
    if selected:
        names.extend(_names(selected.get("call_path") or []))
        names.extend(_names([selected.get("sink")]))
    names.extend([
        "system", "popen", "execve", "execl", "execv",
        "strcpy", "strncpy", "memcpy", "snprintf", "sprintf",
        "malloc", "calloc", "realloc", "free", "sobj_new", "sobj_del",
    ])
    return list(dict.fromkeys(name for name in names if name))


def _scan_cleanup_guards(source_texts: Dict[str, str]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    cleanup_names = "|".join(re.escape(name) for name in sorted(RESOURCE_CLEANUP_CALLS, key=len, reverse=True))
    guard_re = re.compile(
        rf"if\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*(?:\{{[^{{}}]{{0,240}}\}}|{cleanup_names}\s*\(\s*\1\b)",
        re.S,
    )
    for path, text in source_texts.items():
        masked = _mask_c_comments_and_strings(text)
        for match in guard_re.finditer(masked):
            var = match.group(1)
            decl_re = re.compile(
                rf"(?:void|char|int|long|short|size_t|[A-Za-z_][A-Za-z0-9_]*_t|struct\s+[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*)"
                rf"\s*\*+\s*{re.escape(var)}\s*(?:;|,)",
                re.S,
            )
            if decl_re.search(masked):
                findings.append({
                    "file": path,
                    "variable": var,
                    "pattern": "cleanup_guard_on_pointer_without_initializer",
                })
    return findings


def _run_clang_reconstruction_check(source_files: List[str]) -> Dict[str, Any]:
    clang = shutil.which("clang")
    c_files = [path for path in source_files if str(path).endswith(".c") and Path(path).exists()]
    if not clang or not c_files:
        return {
            "status": "skipped",
            "reason": "clang unavailable" if not clang else "no C source files",
            "uninitialized_warning": False,
            "warnings": [],
        }
    include_dirs = sorted({str(Path(path).parent) for path in c_files})
    cmd = [
        clang,
        "-std=gnu11",
        "-fsyntax-only",
        "-Wall",
        "-Wextra",
        "-Wuninitialized",
        "-Wsometimes-uninitialized",
        "-Werror=implicit-function-declaration",
        "-Werror=incompatible-pointer-types",
        "-Werror=return-type",
        *[f"-I{directory}" for directory in include_dirs],
        *c_files,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return {
            "status": "error",
            "reason": str(exc),
            "uninitialized_warning": False,
            "warnings": [],
        }
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    warning_lines = [line for line in combined.splitlines() if "warning:" in line or "error:" in line]
    uninitialized = any(
        marker in combined
        for marker in (
            "[-Wsometimes-uninitialized]",
            "[-Wuninitialized]",
            " is used uninitialized",
            "uninitialized use occurs here",
        )
    )
    return {
        "status": "pass" if result.returncode == 0 else "failed",
        "returncode": result.returncode,
        "command": cmd,
        "uninitialized_warning": uninitialized,
        "warnings": warning_lines[:40],
        "stderr_tail": (result.stderr or "")[-4000:],
    }


def _find_c_function_definitions(text: str, function: str) -> List[str]:
    """Return brace-balanced definitions for one generated C function.

    This deliberately stays a lightweight scanner. Clang remains the syntax
    authority; the scanner only gives the fidelity gate function-scoped label
    and path-function diagnostics even when the translation unit is broken.
    """
    name = str(function or "").strip()
    if not name:
        return []
    masked = _mask_c_comments_and_strings(text)
    definitions: List[str] = []
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", masked):
        paren_start = masked.find("(", match.start())
        depth = 0
        close = -1
        for index in range(paren_start, len(masked)):
            char = masked[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    close = index
                    break
        if close < 0:
            continue
        cursor = close + 1
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if cursor >= len(masked) or masked[cursor] != "{":
            continue
        brace_depth = 0
        end = -1
        for index in range(cursor, len(masked)):
            char = masked[index]
            if char == "{":
                brace_depth += 1
            elif char == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    end = index + 1
                    break
        if end > cursor:
            definitions.append(text[match.start():end])
    return definitions


def _label_blocks_from_source(text: str) -> Dict[str, str]:
    masked = _mask_c_comments_and_strings(text)
    labels = [
        {"label": match.group(1), "start": match.start(), "end": match.end()}
        for match in LABEL_DEFINITION_RE.finditer(masked)
        if match.group(1) not in {"case", "default"}
    ]
    blocks: Dict[str, str] = {}
    for item in labels:
        start = int(item["start"])
        later = [int(other["start"]) for other in labels if int(other["start"]) > start]
        next_label = min(later) if later else len(text)
        terminator = BLOCK_TERMINATOR_RE.search(masked, int(item["end"]), next_label)
        end = terminator.end() if terminator else next_label
        blocks[str(item["label"])] = text[start:end]
    return blocks


def _function_variable_is_pointer(function_text: str, variable: str) -> bool:
    masked = _mask_c_comments_and_strings(function_text)
    return bool(
        re.search(
            rf"\b(?:const\s+)?(?:void|char|short|int|long|unsigned|signed|FILE|[A-Za-z_][A-Za-z0-9_]*_t)"
            rf"(?:\s+[A-Za-z_][A-Za-z0-9_]*)*\s*\*+\s*{re.escape(variable)}\b",
            masked,
        )
    )


def _assignment_preserved(
    function_text: str,
    generated_block_masked: str,
    variable: str,
    value: str,
) -> bool:
    if re.search(
        rf"\b{re.escape(variable)}\s*=\s*{re.escape(value)}\s*;",
        generated_block_masked,
    ):
        return True
    if value in {"0", "NULL", "nullptr"} and _function_variable_is_pointer(function_text, variable):
        null_value = r"(?:0|NULL|nullptr|\(\s*(?:const\s+)?(?:void|char|[A-Za-z_][A-Za-z0-9_]*_t)\s*\*\s*\)\s*0)"
        return bool(
            re.search(
                rf"\b{re.escape(variable)}\s*=\s*{null_value}\s*;",
                generated_block_masked,
            )
        )
    return False


def _check_reconstruction_label_blocks(
    output: Dict[str, Any], source_texts: Dict[str, str]
) -> Dict[str, Any]:
    evidence = output.get("reconstruction_control_flow_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}

    missing_blocks: List[Dict[str, str]] = []
    missing_statements: List[Dict[str, str]] = []
    missing_goto_targets: List[Dict[str, str]] = []
    missing_functions: List[str] = []
    duplicate_functions: List[str] = []
    generated_labels: List[str] = []
    required_count = 0
    for function in evidence.get("functions") or []:
        if not isinstance(function, dict):
            continue
        func_name = str(function.get("function") or "")
        definitions: List[str] = []
        for text in source_texts.values():
            definitions.extend(_find_c_function_definitions(text, func_name))
        if not definitions:
            if func_name:
                missing_functions.append(func_name)
            for block in function.get("required_label_blocks") or []:
                if isinstance(block, dict) and block.get("label"):
                    required_count += 1
                    missing_blocks.append({"function": func_name, "label": str(block["label"])})
            continue
        if len(definitions) > 1:
            duplicate_functions.append(func_name)
        function_text = definitions[0]
        function_blocks = _label_blocks_from_source(function_text)
        function_masked = _mask_c_comments_and_strings(function_text)
        for label in function_blocks:
            generated_labels.append(f"{func_name}:{label}")
        defined_labels = set(function_blocks)
        for target in dict.fromkeys(GOTO_RE.findall(function_masked)):
            if target not in defined_labels:
                missing_goto_targets.append({"function": func_name, "label": target})
        for block in function.get("required_label_blocks") or []:
            if not isinstance(block, dict):
                continue
            label = str(block.get("label") or "")
            if not label:
                continue
            required_count += 1
            generated_block = function_blocks.get(label, "")
            generated_block_masked = _mask_c_comments_and_strings(generated_block)
            if not generated_block:
                missing_blocks.append({"function": func_name, "label": label})
                continue
            for assignment in block.get("key_assignments") or []:
                if not isinstance(assignment, dict):
                    continue
                variable = str(assignment.get("variable") or "")
                value = str(assignment.get("value") or "")
                if not variable or not value:
                    continue
                if not _assignment_preserved(function_text, generated_block_masked, variable, value):
                    missing_statements.append(
                        {
                            "function": func_name,
                            "label": label,
                            "kind": "assignment",
                            "statement": str(assignment.get("statement") or f"{variable} = {value};"),
                        }
                    )
            for call in block.get("key_calls") or []:
                name = str(call or "")
                if name and not re.search(rf"\b{re.escape(name)}\s*\(", generated_block_masked):
                    missing_statements.append(
                        {"function": func_name, "label": label, "kind": "call", "statement": f"{name}(...)"}
                    )
            for target in block.get("goto_targets") or []:
                name = str(target or "")
                if name and not re.search(rf"\bgoto\s+{re.escape(name)}\s*;", generated_block_masked):
                    missing_statements.append(
                        {"function": func_name, "label": label, "kind": "goto", "statement": f"goto {name};"}
                    )

    return {
        "status": (
            "skipped"
            if not (evidence.get("functions") or [])
            else (
                "failed"
                if missing_blocks or missing_statements or missing_goto_targets or missing_functions or duplicate_functions
                else "pass"
            )
        ),
        "required_label_block_count": required_count,
        "missing_required_label_blocks": missing_blocks,
        "missing_required_label_statements": missing_statements,
        "missing_goto_targets": missing_goto_targets,
        "missing_required_function_definitions": list(dict.fromkeys(missing_functions)),
        "duplicate_required_function_definitions": list(dict.fromkeys(duplicate_functions)),
        "generated_label_count": len(generated_labels),
        "generated_labels": sorted(generated_labels)[:100],
        "evidence_function_count": len(evidence.get("functions") or []) if isinstance(evidence.get("functions"), list) else 0,
    }


_PRINTF_SPEC_RE = re.compile(
    r"%(?!%)(?:[-+ #0']*)?(?:\*|\d+)?(?:\.(?:\*|\d+))?(?:hh|h|ll|l|j|z|t|L)?[diuoxXfFeEgGaAcspn]"
)


def _split_c_call_args(args_text: str) -> List[str]:
    args: List[str] = []
    current: List[str] = []
    depth = 0
    quote = ""
    escape = False
    for ch in args_text:
        if quote:
            current.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = ""
            continue
        if ch in {'"', "'"}:
            quote = ch
            current.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            arg = "".join(current).strip()
            if arg:
                args.append(arg)
            current = []
        else:
            current.append(ch)
    arg = "".join(current).strip()
    if arg:
        args.append(arg)
    return args


def _format_argument_parity_check(output: Dict[str, Any], source_texts: Dict[str, str]) -> Dict[str, Any]:
    evidence = output.get("reconstruction_semantic_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    suspicious = [
        item
        for item in evidence.get("varargs_dataflow_suspicion") or []
        if isinstance(item, dict) and item.get("callee")
    ]
    if not suspicious:
        return {"status": "skipped", "unresolved": [], "resolved": []}
    generated_text = "\n".join(source_texts.values())
    unresolved: List[Dict[str, Any]] = []
    resolved: List[Dict[str, Any]] = []
    for item in suspicious:
        callee = str(item.get("callee") or "")
        format_arg = str(item.get("format_argument") or "")
        try:
            required = int(item.get("format_placeholder_count") or 0)
        except (TypeError, ValueError):
            required = 0
        candidates = []
        for match in re.finditer(rf"\b{re.escape(callee)}\s*\(([^;\n]*)\)\s*;", generated_text):
            args = _split_c_call_args(match.group(1))
            if not args:
                continue
            if format_arg and args[0].strip() != format_arg:
                continue
            candidates.append(
                {
                    "call": match.group(0),
                    "argument_count": len(args),
                    "visible_vararg_count": max(0, len(args) - 1),
                }
            )
        ok = any(candidate["visible_vararg_count"] >= required for candidate in candidates)
        record = {
            "callee": callee,
            "function": item.get("function", ""),
            "format_argument": format_arg,
            "format_placeholder_count": required,
            "original_call": item.get("call", ""),
            "reconstructed_calls": candidates[:5],
        }
        if ok:
            resolved.append(record)
        else:
            unresolved.append(record)
    return {
        "status": "failed" if unresolved else "pass",
        "unresolved": unresolved,
        "resolved": resolved,
    }


def _argument_count_parity_check(output: Dict[str, Any], source_texts: Dict[str, str]) -> Dict[str, Any]:
    evidence = output.get("call_argument_count_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    risks = [
        item
        for item in evidence.get("unresolved_argument_count_risks") or []
        if isinstance(item, dict)
        and (
            item.get("kind") == "indirect_call_argument_count_unresolved"
            or (item.get("callee") and item.get("required_arg_count"))
        )
    ]
    if not risks:
        return {"status": "skipped", "unresolved": [], "resolved": []}
    generated_text = "\n".join(source_texts.values())
    unresolved: List[Dict[str, Any]] = []
    resolved: List[Dict[str, Any]] = []
    for item in risks:
        callee = str(item.get("callee") or "")
        if item.get("kind") == "indirect_call_argument_count_unresolved" or callee == "<indirect>":
            unresolved.append(
                {
                    "kind": str(item.get("kind") or "indirect_call_argument_count_unresolved"),
                    "callee": callee or "<indirect>",
                    "function": item.get("function", ""),
                    "required_arg_count": item.get("required_arg_count", 0),
                    "original_call": item.get("call") or item.get("call_instruction") or "",
                    "reconstructed_calls": [],
                }
            )
            continue
        try:
            required = int(item.get("required_arg_count") or 0)
        except (TypeError, ValueError):
            required = 0
        if required <= 0:
            continue
        candidates = []
        for match in re.finditer(rf"\b{re.escape(callee)}\s*\(([^;\n]*)\)\s*;", generated_text):
            args = _split_c_call_args(match.group(1))
            candidates.append(
                {
                    "call": match.group(0),
                    "argument_count": len(args),
                }
            )
        ok = any(candidate["argument_count"] >= required for candidate in candidates)
        record = {
            "kind": str(item.get("kind") or "decompiled_callsite_argument_count_incomplete"),
            "callee": callee,
            "function": item.get("function", ""),
            "required_arg_count": required,
            "visible_decompile_arg_count": item.get("visible_decompile_arg_count", 0),
            "original_call": item.get("call", ""),
            "required_sources": item.get("required_sources", []),
            "reconstructed_calls": candidates[:8],
        }
        if ok:
            resolved.append(record)
        else:
            unresolved.append(record)
    return {
        "status": "failed" if unresolved else "pass",
        "unresolved": unresolved,
        "resolved": resolved,
    }


def evaluate_reconstruction_fidelity(output: Dict[str, Any], source_files: List[str]) -> Dict[str, Any]:
    source_texts = {path: _read_text_best_effort(path) for path in source_files if str(path).endswith((".c", ".h"))}
    generated_text = "\n".join(source_texts.values())
    decompile_paths = _source_reference_paths(output)
    decompile_texts = {path: _read_text_best_effort(path) for path in decompile_paths if Path(path).exists()}
    decompile_text = "\n".join(decompile_texts.values())

    supplied = output.get("llm_reconstruction_fidelity")
    if not isinstance(supplied, dict):
        supplied = output.get("reconstruction_fidelity")
    supplied = supplied if isinstance(supplied, dict) else {}
    violations = [str(v) for v in supplied.get("violations") or [] if str(v).strip()]
    if output.get("control_flow_rewrite") is True or supplied.get("control_flow_rewrite") is True:
        violations.append("control_flow_rewrite_requires_manual_equivalence_or_gate_approval")
    for key in RECONSTRUCTION_FIDELITY_KEYS:
        if key in supplied and supplied.get(key) is False:
            violations.append(f"{key}=false")

    clang_check = _run_clang_reconstruction_check(source_files)
    cleanup_findings = _scan_cleanup_guards(source_texts)
    label_block_check = _check_reconstruction_label_blocks(output, source_texts)
    format_argument_parity = _format_argument_parity_check(output, source_texts)
    argument_count_parity = _argument_count_parity_check(output, source_texts)
    if clang_check.get("status") in {"failed", "error"}:
        violations.append("clang_syntax_failed")
    if clang_check.get("uninitialized_warning"):
        violations.append("clang_uninitialized_cleanup_or_use_before_init")
    for function in label_block_check.get("missing_required_function_definitions") or []:
        violations.append(f"missing_required_function_definition:{function}")
    for function in label_block_check.get("duplicate_required_function_definitions") or []:
        violations.append(f"duplicate_required_function_definition:{function}")
    for item in label_block_check.get("missing_goto_targets") or []:
        violations.append(f"missing_goto_target:{item.get('function')}:{item.get('label')}")
    for item in label_block_check.get("missing_required_label_blocks") or []:
        violations.append(f"missing_required_label_block:{item.get('label')}")
    for item in label_block_check.get("missing_required_label_statements") or []:
        violations.append(
            f"label_block_statement_missing:{item.get('label')}:{item.get('kind')}:{item.get('statement')}"
        )
    if format_argument_parity.get("status") == "failed":
        violations.append("varargs_dataflow_unresolved")
    if argument_count_parity.get("status") == "failed":
        violations.append("argument_count_unresolved")
        violations.append("reconstructed_callsite_missing_required_arguments")

    parity: Dict[str, Any] = {
        "status": "skipped",
        "missing_calls": {},
        "missing_literals": [],
    }
    if decompile_text and generated_text:
        names = _interesting_call_names(output)
        original_counts = _count_named_calls(decompile_text, names)
        generated_counts = _count_named_calls(generated_text, names)
        missing_calls = {
            name: {"original": original_counts[name], "reconstructed": generated_counts.get(name, 0)}
            for name in original_counts
            if original_counts.get(name, 0) > generated_counts.get(name, 0)
        }
        original_literals = [
            value for value in _extract_concatenated_string_literals(decompile_text)
            if len(value) >= 3 and (any(ch in value for ch in ("/", "%", "_")) or value.isupper())
        ]
        generated_literals = set(_extract_concatenated_string_literals(generated_text))
        missing_literals = [value for value in original_literals if value not in generated_literals][:20]
        parity = {
            "status": "warn" if missing_calls or missing_literals else "pass",
            "missing_calls": missing_calls,
            "missing_literals": missing_literals,
        }

    dataflow_status = supplied.get("dataflow_influence_status")
    if argument_count_parity.get("status") == "failed":
        dataflow_status = "argument_count_unresolved"
    elif format_argument_parity.get("status") == "failed":
        dataflow_status = "varargs_dataflow_unresolved"

    status = "failed" if violations else ("warn" if parity.get("status") == "warn" else "pass")
    return {
        "status": status,
        "control_flow_preserved": supplied.get("control_flow_preserved", not bool(output.get("control_flow_rewrite"))),
        "definite_assignment_passed": supplied.get("definite_assignment_passed", not clang_check.get("uninitialized_warning")),
        "cleanup_state_preserved": supplied.get("cleanup_state_preserved", not clang_check.get("uninitialized_warning")),
        "callsite_parity_preserved": supplied.get("callsite_parity_preserved", parity.get("status") != "warn"),
        "argument_count_parity": supplied.get("argument_count_parity", argument_count_parity.get("status") in {"pass", "skipped"}),
        "literal_parity_preserved": supplied.get("literal_parity_preserved", not bool(parity.get("missing_literals"))),
        "format_argument_parity": supplied.get("format_argument_parity", format_argument_parity.get("status") in {"pass", "skipped"}),
        "label_block_preserved": supplied.get("label_block_preserved", label_block_check.get("status") in {"pass", "skipped"}),
        "missing_required_label_blocks": [
            item.get("label") for item in label_block_check.get("missing_required_label_blocks") or []
        ],
        "control_flow_evidence_used": label_block_check.get("status") != "skipped",
        "dataflow_influence_status": dataflow_status or "unknown",
        "violations": list(dict.fromkeys(violations)),
        "clang_check": clang_check,
        "cleanup_guard_findings": cleanup_findings,
        "label_block_check": label_block_check,
        "parity": parity,
        "varargs_dataflow_check": format_argument_parity,
        "argument_count_parity_check": argument_count_parity,
    }


def _source_resolution_failed_reconstruction_fidelity(output: Dict[str, Any]) -> Dict[str, Any]:
    supplied = output.get("llm_reconstruction_fidelity")
    if not isinstance(supplied, dict):
        supplied = output.get("reconstruction_fidelity")
    supplied = supplied if isinstance(supplied, dict) else {}
    violations = [str(v) for v in supplied.get("violations") or [] if str(v).strip()]
    violations.append("source_file_resolution_failed")
    return {
        "status": "failed",
        "control_flow_preserved": supplied.get("control_flow_preserved", True),
        "definite_assignment_passed": supplied.get("definite_assignment_passed", False),
        "cleanup_state_preserved": supplied.get("cleanup_state_preserved", False),
        "callsite_parity_preserved": supplied.get("callsite_parity_preserved", False),
        "argument_count_parity": supplied.get("argument_count_parity", False),
        "literal_parity_preserved": supplied.get("literal_parity_preserved", False),
        "format_argument_parity": supplied.get("format_argument_parity", False),
        "label_block_preserved": supplied.get("label_block_preserved", False),
        "missing_required_label_blocks": [],
        "control_flow_evidence_used": False,
        "dataflow_influence_status": supplied.get("dataflow_influence_status") or "unknown",
        "violations": list(dict.fromkeys(violations)),
        "clang_check": {
            "status": "skipped",
            "reason": "source file resolution failed",
            "uninitialized_warning": False,
            "warnings": [],
        },
        "cleanup_guard_findings": [],
        "label_block_check": {
            "status": "skipped",
            "reason": "source file resolution failed",
            "required_label_block_count": 0,
            "missing_required_label_blocks": [],
            "missing_required_label_statements": [],
            "missing_goto_targets": [],
            "missing_required_function_definitions": [],
            "duplicate_required_function_definitions": [],
            "generated_label_count": 0,
            "generated_labels": [],
            "evidence_function_count": 0,
        },
        "parity": {
            "status": "skipped",
            "missing_calls": {},
            "missing_literals": [],
        },
        "varargs_dataflow_check": {
            "status": "skipped",
            "reason": "source file resolution failed",
            "unresolved": [],
            "resolved": [],
        },
        "argument_count_parity_check": {
            "status": "skipped",
            "reason": "source file resolution failed",
            "unresolved": [],
            "resolved": [],
        },
    }


def validate_reconstruction_artifacts(state: Dict[str, Any], output: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve and deterministically validate Agent4's generated artifacts."""
    source_resolution = _resolve_reconstruction_source_files(state, output)
    resolved = list(source_resolution.get("source_files_resolved") or [])
    resolution_failed = bool(
        source_resolution.get("source_files_missing")
        or source_resolution.get("source_files_ambiguous")
        or not resolved
    )
    fidelity = (
        _source_resolution_failed_reconstruction_fidelity(output)
        if resolution_failed
        else evaluate_reconstruction_fidelity(output, resolved)
    )
    return {
        "status": "failed" if fidelity.get("status") == "failed" or resolution_failed else fidelity.get("status"),
        "source_resolution": source_resolution,
        "source_files": resolved,
        "reconstruction_fidelity": fidelity,
    }


def _symbolic_result_is_authoritative(result: Dict[str, Any]) -> bool:
    """Accept equivalence only from a reproducible deterministic result.

    Negative/unknown evidence is always safe to honor.  A pass additionally
    requires an UNSAT result, a known proof method, and both artifact digests;
    this prevents an Agent4 self-assessment from upgrading campaign quality.
    """
    status = str(result.get("equivalence_status") or "not_generated")
    if status != "bounded_path_equivalent":
        return status in EQUIVALENCE_STATUSES
    if str(result.get("solver_result") or "").lower() != "unsat":
        return False
    if result.get("proof_method") not in {"canonical_identity", "exhaustive_finite_domain", "smt"}:
        return False
    digests = result.get("artifact_digests")
    return bool(
        isinstance(digests, dict)
        and isinstance(digests.get("original"), dict)
        and digests["original"]
        and isinstance(digests.get("reconstructed"), dict)
        and digests["reconstructed"]
    )


def evaluate_symbolic_equivalence_evidence(
    state: Dict[str, Any], output: Dict[str, Any]
) -> Dict[str, Any]:
    """Run supplied SPSC pairs and bind deterministic results to contracts."""
    pairs = output.get("symbolic_contract_pairs")
    pairs = pairs if isinstance(pairs, list) else []
    if pairs:
        gate = run_symbolic_equivalence_gate([pair for pair in pairs if isinstance(pair, dict)])
        gate["deterministic"] = True
        output["symbolic_equivalence_gate"] = gate
        output["symbolic_equivalence_results"] = gate.get("results", [])

    raw_results = output.get("symbolic_equivalence_results")
    if not isinstance(raw_results, list):
        supplied_gate = output.get("symbolic_equivalence_gate")
        raw_results = supplied_gate.get("results", []) if isinstance(supplied_gate, dict) else []
    results = [result for result in raw_results if isinstance(result, dict) and _symbolic_result_is_authoritative(result)]

    selected = output.get("selected_contract") if isinstance(output.get("selected_contract"), dict) else {}
    selected_id = str(selected.get("contract_id") or output.get("selected_contract_id") or "")
    summaries: List[Dict[str, Any]] = []
    for contract in state.get("semantic_contracts") or []:
        if not isinstance(contract, dict) or (selected_id and str(contract.get("contract_id") or "") != selected_id):
            continue
        contract_id = str(contract.get("contract_id") or "")
        relevant = [
            result
            for result in results
            if not result.get("contract_id") or str(result.get("contract_id")) == contract_id
        ]
        required = bool(contract.get("symbolic_path_contract_refs") or pairs or relevant)
        summary = apply_symbolic_equivalence_results(contract, relevant, required=required)
        summary["contract_id"] = contract_id
        summaries.append(summary)

    blocking = [summary for summary in summaries if summary.get("required") and summary.get("status") != "bounded_path_equivalent"]
    if blocking:
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        output["bounded_semantic_equivalence"] = blocking[0]["status"]
    elif summaries and any(summary.get("required") for summary in summaries):
        output["bounded_semantic_equivalence"] = "bounded_path_equivalent"
    return {
        "status": "fail" if blocking else "pass",
        "contracts": summaries,
        "results": results,
        "blocking_contract_ids": [summary["contract_id"] for summary in blocking],
    }


def update_contracts_from_reconstruction(state: Dict[str, Any], output: Dict[str, Any]) -> None:
    evaluate_symbolic_equivalence_evidence(state, output)
    llm_validation = output.get("llm_reconstruction_validation")
    llm_validation = llm_validation if isinstance(llm_validation, dict) else {}
    combined_validation = output.get("agent4_combined_validation")
    combined_validation = combined_validation if isinstance(combined_validation, dict) else {}
    if llm_validation:
        for field in ("source_to_sink_complete", "campaign_eligible", "semantic_gap", "semantic_gap_kind", "fidelity", "critical_semantic_stubs"):
            if field in llm_validation:
                output[field] = llm_validation[field]
    if combined_validation and combined_validation.get("status") != "pass":
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        if output.get("fidelity") != "failed":
            output["fidelity"] = "semantic_gap_target"
    fidelity = str(output.get("fidelity") or "semantic_gap_target")
    critical_stubs = set(_names(llm_validation.get("critical_semantic_stubs", output.get("critical_semantic_stubs", []))))
    source_complete = bool(output.get("source_to_sink_complete"))
    eligible = bool(output.get("campaign_eligible"))
    reconstruction_fidelity = output.get("reconstruction_fidelity")
    reconstruction_fidelity = reconstruction_fidelity if isinstance(reconstruction_fidelity, dict) else {}
    if combined_validation:
        reconstruction_fidelity = {
            "status": combined_validation.get("status"),
            "violations": [
                str(item.get("message") or item.get("code") or "")
                for item in combined_validation.get("blocking_findings") or []
                if isinstance(item, dict)
            ],
            "rule_results": list(llm_validation.get("rule_results") or []),
            "semantic_equivalence_notes": list(llm_validation.get("semantic_equivalence_notes") or []),
            "critical_semantic_stubs": list(llm_validation.get("critical_semantic_stubs") or []),
            "semantic_gap_kind": str(llm_validation.get("semantic_gap_kind") or "none"),
            "llm_validator": True,
            "compiler_check": True,
            "agent4_combined_validation": True,
        }
        output["reconstruction_fidelity"] = reconstruction_fidelity
    elif llm_validation:
        reconstruction_fidelity = {
            "status": llm_validation.get("status"),
            "violations": list(llm_validation.get("violations") or []),
            "rule_results": list(llm_validation.get("rule_results") or []),
            "semantic_equivalence_notes": list(llm_validation.get("semantic_equivalence_notes") or []),
            "critical_semantic_stubs": list(llm_validation.get("critical_semantic_stubs") or []),
            "semantic_gap_kind": str(llm_validation.get("semantic_gap_kind") or "none"),
            "llm_validator": True,
        }
        output["reconstruction_fidelity"] = reconstruction_fidelity
    fidelity_violations = [str(v) for v in reconstruction_fidelity.get("violations") or [] if str(v).strip()]
    if fidelity_violations or reconstruction_fidelity.get("status") in {"failed", "fail"}:
        fidelity = "semantic_gap_target" if fidelity != "failed" else "failed"
        eligible = False
    selected = output.get("selected_contract") if isinstance(output.get("selected_contract"), dict) else {}
    selected_id = str(selected.get("contract_id") or output.get("selected_contract_id") or "")

    for contract in state.get("semantic_contracts", []):
        if selected_id and contract.get("contract_id") != selected_id:
            continue
        quality = contract.setdefault("quality", {})
        quality["fidelity"] = fidelity
        quality["source_to_sink_complete"] = source_complete
        quality["campaign_eligible"] = eligible
        quality["critical_semantic_stubs"] = sorted(critical_stubs)
        if reconstruction_fidelity:
            quality["reconstruction_fidelity"] = reconstruction_fidelity
        if not fidelity_violations and fidelity not in {"semantic_gap_target", "failed"} and source_complete and not critical_stubs:
            _clear_stale_reconstruction_reasons(quality)
        if fidelity_violations:
            quality.setdefault("reasons", []).append(
                "Reconstruction fidelity violations: " + "; ".join(fidelity_violations)
            )
            downgrade_contract(
                contract,
                "semantic_gap_target",
                "Reconstruction fidelity gate failed.",
            )
        if fidelity in {"semantic_gap_target", "failed"}:
            quality.setdefault("reasons", []).append(f"Reconstruction fidelity is {fidelity}.")
        if critical_stubs:
            quality.setdefault("reasons", []).append(
                "Reconstruction reported semantic stubs: " + ", ".join(sorted(critical_stubs))
            )
            if not eligible:
                downgrade_contract(
                    contract,
                    "semantic_gap_target",
                    "Critical semantic stubs remain on a campaign-blocking path: " + ", ".join(sorted(critical_stubs)),
                )
        if not source_complete:
            downgrade_contract(contract, "semantic_gap_target", "Source-to-sink contract is incomplete.")
    # Re-apply after LLM fields are merged so deterministic UNSAT/SAT/UNKNOWN
    # evidence remains authoritative over Agent4's campaign self-assessment.
    evaluate_symbolic_equivalence_evidence(state, output)


def _agent4_transport_error(state: Dict[str, Any], output: Dict[str, Any]) -> str:
    record = (state.get("agent_outputs") or {}).get("agent4_decompiler") or {}
    raw = str(record.get("raw") or "") if isinstance(record, dict) else ""
    haystack = "\n".join(
        str(value or "")
        for value in (
            raw,
            output.get("error"),
            output.get("stderr"),
            output.get("raw_preview"),
        )
    ).lower()
    if "certificate" in haystack or "unknown_certificate_verification_error" in haystack:
        return "agent_transport_tls_error"
    if "unable to connect to api" in haystack or "connection error" in haystack:
        return "agent_transport_connection_error"
    return ""


def run_reconstruction_gate(state: Dict[str, Any], output: Dict[str, Any]) -> Dict[str, Any]:
    reasons: List[str] = []
    source_files = output.get("source_files") or []
    source_resolution = _resolve_reconstruction_source_files(state, output)
    existing = list(source_resolution.get("source_files_resolved") or [])
    missing = list(source_resolution.get("source_files_missing") or [])
    ambiguous = list(source_resolution.get("source_files_ambiguous") or [])
    if existing:
        output["source_files"] = existing
    llm_validation = output.get("llm_reconstruction_validation")
    llm_validation = llm_validation if isinstance(llm_validation, dict) else {}
    compile_check = output.get("agent4_compile_check")
    compile_check = compile_check if isinstance(compile_check, dict) else {}
    combined_validation = output.get("agent4_combined_validation")
    combined_validation = combined_validation if isinstance(combined_validation, dict) else {}
    llm_status = str(llm_validation.get("status") or "").strip().lower()
    llm_status_valid = llm_status in {"pass", "fail", "warn"}
    combined_status = str(combined_validation.get("status") or "").strip().lower()
    combined_status_valid = combined_status in {"pass", "fail"}
    if llm_validation:
        for field in ("source_to_sink_complete", "campaign_eligible", "semantic_gap", "semantic_gap_kind", "fidelity", "critical_semantic_stubs"):
            if field in llm_validation:
                output[field] = llm_validation[field]
    if combined_validation and combined_status != "pass":
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        if output.get("fidelity") != "failed":
            output["fidelity"] = "semantic_gap_target"
    fidelity = str(output.get("fidelity") or "")
    critical_stubs = _names(llm_validation.get("critical_semantic_stubs", output.get("critical_semantic_stubs", [])))
    semantic_gap_kind = str(llm_validation.get("semantic_gap_kind") or output.get("semantic_gap_kind") or "none")
    reconstruction_fidelity = output.get("reconstruction_fidelity")
    reconstruction_fidelity = reconstruction_fidelity if isinstance(reconstruction_fidelity, dict) else {}
    if combined_validation:
        combined_violations: List[str] = []
        for item in combined_validation.get("blocking_findings") or []:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "").strip()
            message = str(item.get("message") or "").strip()
            if code == "evaluator_inconsistent_fields" and message and message != code:
                combined_violations.append(f"{code}:{message}")
            else:
                combined_violations.append(message or code)
        reconstruction_fidelity = {
            "status": combined_status,
            "violations": combined_violations,
            "rule_results": list(llm_validation.get("rule_results") or []),
            "semantic_equivalence_notes": list(llm_validation.get("semantic_equivalence_notes") or []),
            "repair_hints": list(combined_validation.get("repair_hints") or []),
            "critical_semantic_stubs": list(llm_validation.get("critical_semantic_stubs") or []),
            "semantic_gap_kind": semantic_gap_kind,
            "llm_validator": True,
            "compiler_check": True,
            "agent4_combined_validation": True,
        }
    elif llm_validation:
        reconstruction_fidelity = {
            "status": llm_status,
            "violations": list(llm_validation.get("violations") or []),
            "rule_results": list(llm_validation.get("rule_results") or []),
            "semantic_equivalence_notes": list(llm_validation.get("semantic_equivalence_notes") or []),
            "repair_hints": list(llm_validation.get("repair_hints") or []),
            "critical_semantic_stubs": list(llm_validation.get("critical_semantic_stubs") or []),
            "semantic_gap_kind": semantic_gap_kind,
            "llm_validator": True,
        }
    output["reconstruction_fidelity"] = reconstruction_fidelity

    if output.get("status") not in {"success", "semantic_gap"}:
        reasons.append(f"Reconstruction status is {output.get('status')!r}.")
    if not source_files:
        reasons.append("Reconstruction did not emit source_files.")
    if missing or ambiguous:
        reasons.append("Reconstruction source file resolution issues were provided to the LLM validator.")
    if fidelity not in FIDELITY_RANK:
        reasons.append("Reconstruction did not emit a recognized fidelity class.")
    if critical_stubs:
        reasons.append("Critical semantic stubs remain: " + ", ".join(critical_stubs))
    if output.get("source_to_sink_complete") is False:
        reasons.append("source_to_sink_complete is false.")
    consistency_failures: List[str] = []
    if output.get("campaign_eligible") and output.get("source_to_sink_complete") is False:
        consistency_failures.append("campaign_eligible_true_requires_source_to_sink_complete_true")
    if output.get("campaign_eligible") and output.get("semantic_gap") and semantic_gap_kind != "non_blocking_dependency_gap":
        consistency_failures.append("campaign_eligible_true_requires_no_campaign_blocking_semantic_gap")
    if output.get("campaign_eligible") and critical_stubs:
        consistency_failures.append("campaign_eligible_true_requires_no_critical_semantic_stubs")
    if combined_status == "pass" and output.get("source_to_sink_complete") is False:
        consistency_failures.append("combined_pass_requires_source_to_sink_complete_true")
    if combined_status == "pass" and output.get("semantic_gap") and semantic_gap_kind != "non_blocking_dependency_gap":
        consistency_failures.append("combined_pass_requires_no_campaign_blocking_semantic_gap")
    if combined_status == "pass" and critical_stubs:
        consistency_failures.append("combined_pass_requires_no_critical_semantic_stubs")
    if consistency_failures:
        reasons.append("Agent4 evaluator fields are inconsistent: " + "; ".join(consistency_failures))
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        if output.get("fidelity") != "failed":
            output["fidelity"] = "semantic_gap_target"
        if combined_validation:
            combined_validation.setdefault("blocking_findings", [])
            existing_codes = {
                str(item.get("code") or "")
                for item in combined_validation.get("blocking_findings") or []
                if isinstance(item, dict)
            }
            for failure in consistency_failures:
                if failure in existing_codes:
                    continue
                combined_validation["blocking_findings"].append(
                    _gate_finding("evaluator_inconsistent_fields", failure, "agent4_decompiler", True, source_files)
                )
            combined_validation["status"] = "fail"
            combined_status = "fail"
        reconstruction_fidelity["status"] = "fail"
        reconstruction_fidelity.setdefault("violations", [])
        for failure in consistency_failures:
            violation = f"evaluator_inconsistent_fields:{failure}"
            if violation not in reconstruction_fidelity["violations"]:
                reconstruction_fidelity["violations"].append(violation)
        output["reconstruction_fidelity"] = reconstruction_fidelity
    if not combined_validation:
        reasons.append("Agent4 combined evaluator/compiler validation is missing.")
    elif not combined_status_valid:
        reasons.append("Agent4 combined evaluator/compiler validation has invalid status.")
    elif combined_status == "fail":
        findings = [
            str(item.get("message") or item.get("code") or "")
            for item in combined_validation.get("blocking_findings") or []
            if isinstance(item, dict)
        ]
        reasons.append(
            "Agent4 combined evaluator/compiler validation failed: "
            + "; ".join(findings or ["unknown finding"])
        )
    if llm_validation and not llm_status_valid:
        reasons.append("Agent4 LLM reconstruction validation has invalid status.")
    elif llm_validation and llm_status == "warn":
        reasons.append("Agent4 LLM reconstruction validation reported warnings.")

    fidelity_failed = (not combined_validation) or (not combined_status_valid) or combined_status != "pass"
    if fidelity_failed:
        output["campaign_eligible"] = False
        output["semantic_gap"] = True
        if output.get("fidelity") != "failed":
            output["fidelity"] = "semantic_gap_target"
        output.setdefault("error", "Agent4 combined evaluator/compiler validation failed.")

    symbolic_summary = evaluate_symbolic_equivalence_evidence(state, output)
    symbolic_statuses = [
        str(item.get("status") or "not_generated")
        for item in symbolic_summary.get("contracts") or []
        if item.get("required")
    ]
    if symbolic_summary.get("blocking_contract_ids"):
        reasons.append(
            "Deterministic symbolic equivalence is incomplete: "
            + ", ".join(
                f"{item.get('contract_id')}={item.get('status')}"
                for item in symbolic_summary.get("contracts") or []
                if item.get("required") and item.get("status") != "bounded_path_equivalent"
            )
        )
    symbolic_blocking = bool(symbolic_summary.get("blocking_contract_ids"))
    symbolic_mismatch = "semantic_mismatch" in symbolic_statuses
    hard_fail = output.get("status") in {"failed", "error"} or fidelity_failed or symbolic_blocking
    status = "fail" if hard_fail else ("warn" if reasons else "pass")
    blocking_findings: List[Dict[str, Any]] = []
    diagnostic_findings: List[Dict[str, Any]] = []
    transport_code = _agent4_transport_error(state, output)
    source_refs = [str(path) for path in existing or source_files if str(path)]
    if transport_code:
        blocking_findings.append(
            _gate_finding(
                transport_code,
                "Agent4 transport failed before reconstruction artifacts could be validated.",
                "agent4_decompiler",
                False,
            )
        )
    else:
        if not llm_validation:
            blocking_findings.append(
                _gate_finding(
                    "llm_reconstruction_validation_missing",
                    "Agent4 output has no LLM reconstruction validation result.",
                    "agent4_decompiler",
                    True,
                    source_refs,
                )
            )
        if not combined_validation:
            blocking_findings.append(
                _gate_finding(
                    "agent4_combined_validation_missing",
                    "Agent4 output has no combined evaluator/compiler validation result.",
                    "agent4_decompiler",
                    True,
                    source_refs,
                )
            )
        for finding in combined_validation.get("blocking_findings") or []:
            if not isinstance(finding, dict):
                continue
            code = str(finding.get("code") or "agent4_combined_validation_failed")
            message = str(finding.get("message") or code)
            blocking_findings.append(_gate_finding(code, message, "agent4_decompiler", True, source_refs))
    if combined_validation:
        for finding in combined_validation.get("diagnostic_findings") or []:
            if not isinstance(finding, dict):
                continue
            diagnostic_findings.append(
                _gate_finding(
                    str(finding.get("code") or "agent4_combined_validation_diagnostic"),
                    str(finding.get("message") or finding.get("code") or "Agent4 combined validation diagnostic."),
                    "agent4_decompiler",
                    True,
                    source_refs,
                )
            )
    if llm_status == "warn":
        diagnostic_findings.append(
            _gate_finding(
                "llm_reconstruction_validation_warning",
                "Agent4 LLM validation returned warn; combined validation treats this as blocking.",
                "agent4_decompiler",
                True,
                source_refs,
            )
        )
    if symbolic_mismatch:
        blocking_findings.append(
            _gate_finding(
                "symbolic_semantic_mismatch",
                "Bounded symbolic execution produced a reconstruction counterexample.",
                "agent4_decompiler",
                True,
                source_refs,
            )
        )
    elif symbolic_blocking:
        blocking_findings.append(
            _gate_finding(
                "symbolic_equivalence_incomplete",
                "Required symbolic path equivalence did not prove bounded_path_equivalent.",
                "agent4_decompiler",
                True,
                source_refs,
            )
        )
    return gate_result(
        "reconstruction",
        status,
        reasons=reasons,
        evidence={
            "source_files": source_files,
            "existing_source_files": existing,
            "missing_source_files": missing,
            "ambiguous_source_files": ambiguous,
            "source_resolution": source_resolution,
            "fidelity": fidelity,
            "campaign_eligible": output.get("campaign_eligible"),
            "reconstruction_fidelity": reconstruction_fidelity,
            "llm_reconstruction_validation": llm_validation,
            "agent4_compile_check": compile_check,
            "agent4_combined_validation": combined_validation,
            "symbolic_equivalence": symbolic_summary,
        },
        blocking_findings=blocking_findings if status == "fail" else [],
        diagnostic_findings=diagnostic_findings,
        failure_domain="infrastructure" if transport_code else "reconstruction",
    )


def _contract_symbol(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("name") or value.get("function") or "").strip()
    return str(value or "").strip()


def resolve_firmware_state_model(
    output: Dict[str, Any], inherited_state: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Resolve the canonical state model from inline legacy data, an artifact, or state."""
    inline = output.get("firmware_state_model") if isinstance(output, dict) else None
    if isinstance(inline, dict) and inline:
        return inline
    raw_path = output.get("firmware_state_model_path") if isinstance(output, dict) else None
    if raw_path:
        path = Path(str(raw_path)).expanduser()
        if path.exists() and path.is_file():
            try:
                model = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(model, dict) and model:
                    return model
            except (OSError, json.JSONDecodeError):
                pass
    inherited = (inherited_state or {}).get("firmware_state_model")
    return inherited if isinstance(inherited, dict) else {}


def run_state_model_gate(output: Dict[str, Any], inherited_state: Dict[str, Any]) -> Dict[str, Any]:
    """Check that host execution state was modeled before harness generation."""
    reasons: List[str] = []
    model = resolve_firmware_state_model(output, inherited_state)
    if output.get("status") != "success":
        reasons.append(f"State-model status is {output.get('status')!r}.")
    if not isinstance(model, dict) or not model:
        reasons.append("Agent4.5 did not emit firmware_state_model.")
        return gate_result(
            "state_model",
            "fail",
            reasons=reasons,
            evidence={"has_state_model": False},
        )

    env_vars = model.get("environment_variables") or []
    fixtures = model.get("filesystem_fixtures") or []
    path_remaps = model.get("path_remaps") or []
    sandbox_policy = model.get("filesystem_sandbox_policy") or {}
    channels = model.get("input_channels") or model.get("fuzz_channels") or []
    sink_observation = model.get("sink_observation") or model.get("sink_hooks") or []
    reset_policy = model.get("reset_policy") or {}
    warnings = model.get("warnings") or output.get("state_warnings") or []

    contract = output.get("selected_contract")
    if not isinstance(contract, dict):
        contracts = inherited_state.get("semantic_contracts") or []
        contract = contracts[0] if contracts and isinstance(contracts[0], dict) else {}

    input_kind = str((contract.get("input_channel") or {}).get("kind") or "").lower()
    sink_name = _contract_symbol(contract.get("sink")).lower()
    obligations = " ".join(
        str(o.get("function") or "") + " " + str(o.get("reason") or "")
        for o in contract.get("semantic_obligations", [])
        if isinstance(o, dict)
    ).lower()

    if any(k in input_kind for k in ("http", "cgi", "environment")) and not env_vars:
        reasons.append("HTTP/environment contract has no modeled environment variables.")
    if "file" in input_kind and not fixtures:
        reasons.append("File-oriented contract has no modeled filesystem fixtures.")
    if any(k in obligations for k in ("nvram", "uci", "config", "file", "filesystem")) and not fixtures:
        reasons.append("Contract obligations mention persistent state but no filesystem/config fixture is modeled.")
    if sink_name in {"system", "popen", "execve", "execl", "execvp", "execlp"} and not sink_observation:
        reasons.append(f"Execution sink {sink_name} has no sink observation policy.")
    if fixtures and not path_remaps:
        reasons.append("Filesystem fixtures exist but path_remaps is empty.")
    if (fixtures or path_remaps) and not isinstance(sandbox_policy, dict):
        reasons.append("Filesystem state exists but filesystem_sandbox_policy is missing.")
    elif fixtures or path_remaps:
        if not sandbox_policy.get("enabled"):
            reasons.append("Filesystem state exists but filesystem_sandbox_policy is disabled.")
        required = set(sandbox_policy.get("required_harness_features") or [])
        expected = {
            "mode_sensitive_path_remap",
            "worker_specific_writable_root",
            "shared_readonly_fixture_root",
            "per_testcase_mutable_reset",
        }
        missing_features = sorted(expected - required)
        if missing_features:
            reasons.append("filesystem_sandbox_policy is missing required features: " + ", ".join(missing_features))
    if channels == []:
        reasons.append("No input channels are modeled.")
    if not reset_policy:
        reasons.append("No reset_policy is modeled for per-testcase host state.")

    status = "fail" if output.get("status") in {"failed", "error"} or not isinstance(model, dict) else ("warn" if reasons or warnings else "pass")
    return gate_result(
        "state_model",
        status,
        contract_id=str(model.get("contract_id") or contract.get("contract_id") or ""),
        reasons=reasons + [str(w) for w in warnings if w],
        evidence={
            "has_state_model": True,
            "environment_variable_count": len(env_vars),
            "filesystem_fixture_count": len(fixtures),
            "path_remap_count": len(path_remaps),
            "has_filesystem_sandbox_policy": bool(sandbox_policy),
            "filesystem_sandbox_enabled": bool(isinstance(sandbox_policy, dict) and sandbox_policy.get("enabled")),
            "input_channel_count": len(channels),
            "sink_observation_count": len(sink_observation),
            "has_reset_policy": bool(reset_policy),
        },
    )


def _state_model_requires_filesystem_sandbox(state_model: Any) -> bool:
    if not isinstance(state_model, dict):
        return False
    return any(bool(state_model.get(key)) for key in ("filesystem_fixtures", "path_remaps"))


def _inspect_harness_filesystem_sandbox(driver: Any) -> Dict[str, bool]:
    evidence = {
        "inspected_harness_source": False,
        "has_worker_writable_root": False,
        "has_shared_readonly_root": False,
        "has_mode_sensitive_file_remap": False,
    }
    if not driver:
        return evidence

    try:
        path = Path(str(driver)).expanduser()
        if not path.exists() or not path.is_file():
            return evidence
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return evidence

    evidence["inspected_harness_source"] = True
    evidence["has_worker_writable_root"] = any(
        marker in text
        for marker in ("FIRMFUZZ_FS_RW_BASE", "FIRMFUZZ_WORKER_ID", "fs_workers", "getpid()")
    )
    evidence["has_shared_readonly_root"] = any(
        marker in text
        for marker in ("FIRMFUZZ_FS_RO_BASE", "fs_ro", "read-only fixture", "readonly")
    )
    evidence["has_mode_sensitive_file_remap"] = any(
        marker in text
        for marker in ("fs_mode_is_write", "mode_is_write", "strchr(mode", "write_base")
    )
    return evidence


def _read_harness_text(driver: Any) -> str:
    if not driver:
        return ""
    try:
        path = Path(str(driver)).expanduser()
        if not path.exists() or not path.is_file():
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


HOOK_SINK_SPECS = {
    "command_injection": {
        "system": "sink_hook_system",
        "popen": "sink_hook_popen",
        "execve": "sink_hook_execve",
        "execvp": "sink_hook_execvp",
        "execl": "sink_hook_execl",
        "execlp": "sink_hook_execlp",
        "posix_spawn": "sink_hook_posix_spawn",
    },
    "path_traversal": {
        "open": "sink_hook_open",
        "fopen": "sink_hook_fopen",
        "unlink": "sink_hook_unlink",
        "rename": "sink_hook_rename",
        "stat": "sink_hook_stat",
    },
    "arbitrary_file_access": {
        "open": "sink_hook_open",
        "fopen": "sink_hook_fopen",
        "stat": "sink_hook_stat",
    },
    "arbitrary_file_write": {
        "open": "sink_hook_open",
        "fopen": "sink_hook_fopen",
        "unlink": "sink_hook_unlink",
        "rename": "sink_hook_rename",
    },
    "config_tampering": {
        "nvram_set": "sink_hook_nvram_set",
        "uci_set": "sink_hook_uci_set",
        "config_set": "sink_hook_config_set",
    },
    "ssrf_network_side_effect": {
        "connect": "sink_hook_connect",
        "sendto": "sink_hook_sendto",
    },
    "format_string": {
        "printf": "sink_hook_printf",
        "fprintf": "sink_hook_fprintf",
        "syslog": "sink_hook_syslog",
    },
}

HARD_HOOK_CLASSES = {
    "command_injection",
    "path_traversal",
    "arbitrary_file_access",
    "arbitrary_file_write",
    "config_tampering",
    "ssrf_network_side_effect",
}


def _mask_c_comments_and_strings(text: str) -> str:
    chars = list(text)
    i = 0
    state = "code"
    while i < len(chars):
        c = chars[i]
        nxt = chars[i + 1] if i + 1 < len(chars) else ""
        if state == "code":
            if c == "/" and nxt == "/":
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "line_comment"
                continue
            if c == "/" and nxt == "*":
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "block_comment"
                continue
            if c == '"':
                chars[i] = " "
                i += 1
                state = "string"
                continue
            if c == "'":
                chars[i] = " "
                i += 1
                state = "char"
                continue
        elif state == "line_comment":
            if c == "\n":
                state = "code"
            else:
                chars[i] = " "
        elif state == "block_comment":
            if c == "*" and nxt == "/":
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "code"
                continue
            chars[i] = " " if c != "\n" else "\n"
        elif state == "string":
            if c == "\\" and i + 1 < len(chars):
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if c == '"':
                state = "code"
            chars[i] = " " if c != "\n" else "\n"
        elif state == "char":
            if c == "\\" and i + 1 < len(chars):
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if c == "'":
                state = "code"
            chars[i] = " " if c != "\n" else "\n"
        i += 1
    return "".join(chars)


def _load_hook_rewrite_report(output: Dict[str, Any]) -> Dict[str, Any]:
    raw = output.get("hook_rewrite_report")
    if not raw:
        return {}
    try:
        path = Path(str(raw)).expanduser()
        if path.exists() and path.is_file():
            report = json.loads(path.read_text(encoding="utf-8"))
            return report if isinstance(report, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}
    return {}


def _collect_harness_source_paths(output: Dict[str, Any], inherited_state: Dict[str, Any]) -> List[Path]:
    paths: List[Path] = []
    for raw in output.get("source_files") or []:
        if str(raw).strip():
            paths.append(Path(str(raw)).expanduser())
    outputs = inherited_state.get("agent_outputs") if isinstance(inherited_state.get("agent_outputs"), dict) else {}
    agent4 = ((outputs.get("agent4_decompiler") or {}).get("output") or {}) if isinstance(outputs, dict) else {}
    for raw in agent4.get("source_files") or []:
        if str(raw).strip():
            path = Path(str(raw)).expanduser()
            if path not in paths:
                paths.append(path)
    driver = output.get("fuzzer_driver")
    if driver:
        path = Path(str(driver)).expanduser()
        if path not in paths:
            paths.append(path)
    runtime_sources = {str(Path(str(raw)).expanduser()) for raw in output.get("hook_runtime_sources") or []}
    return [path for path in paths if str(path) not in runtime_sources]


def _scan_direct_sink_calls(paths: List[Path], required_classes: List[str]) -> List[Dict[str, Any]]:
    sinks: Dict[str, str] = {}
    for cls in required_classes:
        sinks.update(HOOK_SINK_SPECS.get(cls, {}))
    findings: List[Dict[str, Any]] = []
    for path in paths:
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        masked = _mask_c_comments_and_strings(text)
        for sink, hook in sinks.items():
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(sink)}\s*\(")
            for match in pattern.finditer(masked):
                # Function definitions/declarations are not callsite evidence.
                line_start = masked.rfind("\n", 0, match.start()) + 1
                prefix = masked[line_start:match.start()].strip()
                if re.search(r"\b(static|extern|inline|int|void|FILE|ssize_t|pid_t)\b", prefix):
                    continue
                findings.append(
                    {
                        "file": str(path),
                        "line": masked.count("\n", 0, match.start()) + 1,
                        "sink": sink,
                        "expected_hook": hook,
                    }
                )
    return findings


def _scan_static_sink_observations(driver: Any) -> List[Dict[str, Any]]:
    text = _read_harness_text(driver)
    if not text:
        return []
    findings: List[Dict[str, Any]] = []
    for match in re.finditer(r"\bfputs\s*\(", text):
        statement = text[match.start(): text.find(";", match.start()) + 1 if text.find(";", match.start()) >= 0 else match.end()]
        if "vulnerability_class" in statement and "sink" in statement and "input_digest" not in statement:
            findings.append({"line": text.count("\n", 0, match.start()) + 1, "kind": "fixed_fputs_sink_observation"})
    for match in re.finditer(r"\bfprintf\s*\(", text):
        statement = text[match.start(): text.find(";", match.start()) + 1 if text.find(";", match.start()) >= 0 else match.end()]
        if "FIRMFUZZ_SINK_REPORT" in text[max(0, match.start() - 500): match.start()] and "vulnerability_class" in statement and "input_digest" not in statement:
            findings.append({"line": text.count("\n", 0, match.start()) + 1, "kind": "fixed_fprintf_sink_observation"})
    return findings


def _scan_pointer_global_sentinel_storage_abuse(driver: Any) -> List[Dict[str, Any]]:
    """Detect harnesses that treat a pointer global's storage as a struct object.

    Decompiled firmware often has globals such as ``void *off_433120`` that are
    pointer carriers, not backing storage for a full linked-list sentinel.  A
    driver that does ``struct node *s = (struct node *)&off_433120; s->prev = ...``
    writes past the 8-byte pointer object before the target runs.  This is a
    harness artifact; a valid harness must allocate real sentinel storage or keep
    the reconstructed global's true shape.
    """
    text = _read_harness_text(driver)
    if not text:
        return []
    masked = _mask_c_comments_and_strings(text)
    pointer_globals: set[str] = set()
    declaration_re = re.compile(
        r"(?m)^\s*(?:extern\s+|static\s+)?(?:const\s+)?"
        r"(?:void|char|unsigned\s+char|int|unsigned\s+int|long|unsigned\s+long|"
        r"size_t|uintptr_t|struct\s+[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*)"
        r"\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*)?;"
    )
    for match in declaration_re.finditer(masked):
        pointer_globals.add(match.group(1))
    if not pointer_globals:
        return []

    findings: List[Dict[str, Any]] = []
    seen: set[Tuple[str, str, int]] = set()
    for global_name in sorted(pointer_globals):
        alias_re = re.compile(
            rf"\bstruct\s+[A-Za-z_][A-Za-z0-9_]*\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)"
            rf"\s*=\s*\([^;]*\*\s*\)\s*&\s*{re.escape(global_name)}\b"
        )
        aliases: List[str] = []
        for match in alias_re.finditer(masked):
            aliases.append(match.group(1))
            line = masked.count("\n", 0, match.start()) + 1
            # The alias declaration alone is suspicious only when followed by
            # member writes; record the line as evidence once a write is found.
            for write in re.finditer(rf"\b{re.escape(match.group(1))}\s*->\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", masked[match.end():]):
                key = (global_name, match.group(1), line)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    {
                        "kind": "pointer_global_as_struct_storage",
                        "global": global_name,
                        "alias": match.group(1),
                        "line": line,
                        "message": (
                            f"Pointer global {global_name} is cast via &{global_name} to struct alias "
                            f"{match.group(1)} and then written through {match.group(1)}->field."
                        ),
                    }
                )
                break
        direct_re = re.compile(
            rf"\(\s*struct\s+[A-Za-z_][A-Za-z0-9_]*\s*\*\s*\)\s*&\s*{re.escape(global_name)}\s*\)\s*->\s*"
            rf"([A-Za-z_][A-Za-z0-9_]*)\s*="
        )
        for match in direct_re.finditer(masked):
            line = masked.count("\n", 0, match.start()) + 1
            key = (global_name, "<direct>", line)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "kind": "pointer_global_as_struct_storage",
                    "global": global_name,
                    "alias": "<direct>",
                    "line": line,
                    "message": (
                        f"Pointer global {global_name} is cast via &{global_name} to a struct "
                        "and written through a member expression."
                    ),
                }
            )
    return findings


def _inspect_harness_vulnerability_hooks(
    driver: Any,
    state_model: Any,
    output: Dict[str, Any],
    inherited_state: Dict[str, Any],
) -> Dict[str, Any]:
    text_parts = [_read_harness_text(driver)]
    for raw in output.get("hook_runtime_sources") or []:
        text_parts.append(_read_harness_text(raw))
    text = "\n".join(part for part in text_parts if part)
    evidence: Dict[str, Any] = {
        "inspected_harness_source": bool(text),
        "has_sink_report": "FIRMFUZZ_SINK_REPORT" in text or "sink_observation_report" in text,
        "missing_hooks": [],
        "hook_functions_found": [],
        "direct_sink_calls_remaining": [],
        "static_sink_observations": [],
        "rewritten_sink_calls": [],
        "hook_report_path": str(output.get("hook_rewrite_report") or ""),
        "side_effect_policy_verified": False,
    }
    observations = state_model.get("sink_observation", []) if isinstance(state_model, dict) else []
    if not isinstance(observations, list):
        observations = []
    required_classes = []
    for observation in observations:
        if isinstance(observation, dict) and observation.get("vulnerability_class"):
            cls = str(observation["vulnerability_class"])
            if cls not in required_classes:
                required_classes.append(cls)
    evidence["required_classes"] = required_classes
    report = _load_hook_rewrite_report(output)
    evidence["rewritten_sink_calls"] = report.get("rewritten_sink_calls", []) if report else []
    evidence["rewritten_call_count"] = int(report.get("rewritten_call_count") or 0) if report else 0
    evidence["newly_rewritten_call_count"] = int(
        report.get("newly_rewritten_call_count", report.get("rewritten_call_count", 0)) or 0
    ) if report else 0
    evidence["already_hooked_call_count"] = int(report.get("already_hooked_call_count") or 0) if report else 0
    evidence["validated_hooked_call_count"] = int(
        report.get("validated_hooked_call_count", report.get("rewritten_call_count", 0)) or 0
    ) if report else 0
    evidence["driver_current_input_injected"] = bool(report.get("driver_current_input_injected")) if report else False
    evidence["missing_required_rewrites"] = report.get("missing_required_rewrites", []) if report else []
    evidence["direct_sink_calls_remaining"] = report.get("direct_sink_calls_remaining", []) if report.get("direct_sink_calls_remaining") else []
    evidence["effective_sink"] = report.get("effective_sink", "") if report else ""
    evidence["original_sink"] = report.get("original_sink", "") if report else ""
    if not text:
        evidence["missing_hooks"] = required_classes
        return evidence
    for cls in required_classes:
        hooks = list(HOOK_SINK_SPECS.get(cls, {}).values())
        found = [hook for hook in hooks if re.search(rf"(?<![A-Za-z0-9_]){re.escape(hook)}\s*\(", text)]
        evidence["hook_functions_found"].extend(found)
        if hooks and not found:
            evidence["missing_hooks"].append(cls)
    evidence["hook_functions_found"] = list(dict.fromkeys(evidence["hook_functions_found"]))
    source_paths = _collect_harness_source_paths(output, inherited_state)
    scanned_direct = _scan_direct_sink_calls(source_paths, required_classes)
    if evidence["direct_sink_calls_remaining"]:
        existing = {
            (str(item.get("file")), int(item.get("line") or 0), str(item.get("sink")))
            for item in evidence["direct_sink_calls_remaining"]
            if isinstance(item, dict)
        }
        for item in scanned_direct:
            key = (str(item.get("file")), int(item.get("line") or 0), str(item.get("sink")))
            if key not in existing:
                evidence["direct_sink_calls_remaining"].append(item)
    else:
        evidence["direct_sink_calls_remaining"] = scanned_direct
    evidence["static_sink_observations"] = _scan_static_sink_observations(driver)
    if required_classes and any(cls in HARD_HOOK_CLASSES for cls in required_classes):
        evidence["side_effect_policy_verified"] = (
            evidence["has_sink_report"]
            and not evidence["missing_hooks"]
            and not evidence["direct_sink_calls_remaining"]
            and evidence["validated_hooked_call_count"] > 0
            and evidence["driver_current_input_injected"]
        )
    return evidence


def run_harness_gate(output: Dict[str, Any], inherited_state: Dict[str, Any]) -> Dict[str, Any]:
    reasons: List[str] = []
    driver = output.get("fuzzer_driver")
    if output.get("status") != "success":
        reasons.append(f"Harness status is {output.get('status')!r}.")
    if not driver:
        reasons.append("Harness did not emit fuzzer_driver.")
    elif not Path(str(driver)).expanduser().exists():
        reasons.append(f"Harness driver path does not exist: {driver}")

    contracts = inherited_state.get("semantic_contracts") or []
    ineligible = [c.get("contract_id") for c in contracts if not c.get("quality", {}).get("campaign_eligible")]
    if ineligible:
        reasons.append("Upstream contract is not campaign eligible: " + ", ".join(str(c) for c in ineligible[:5]))

    state_model = inherited_state.get("firmware_state_model")
    if not isinstance(state_model, dict) or not state_model:
        reasons.append("No firmware_state_model reached the harness gate.")

    env_shim_evidence: Dict[str, Any] = {"required": False, "status": "not_required"}
    env_variables = state_model.get("environment_variables", []) if isinstance(state_model, dict) else []
    if isinstance(env_variables, list) and any(isinstance(item, dict) and item.get("name") for item in env_variables):
        env_shim_evidence["required"] = True
        report_path = Path(str(output.get("env_shim_report") or "")).expanduser()
        env_shim_evidence["report"] = str(report_path)
        if not report_path.exists():
            reasons.append("Harness did not emit env_shim_report for modeled environment variables.")
            env_shim_evidence["status"] = "missing"
        else:
            try:
                env_report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                env_report = {}
            env_shim_evidence.update(env_report)
            violations = env_report.get("violations") if isinstance(env_report, dict) else ["Invalid env shim report."]
            if not isinstance(env_report, dict) or env_report.get("strategy") != "fixed_buffer_getenv_shim":
                reasons.append("Harness environment shim does not use fixed_buffer_getenv_shim.")
            if violations:
                reasons.append("Harness contains unsafe persistent environment mutation calls.")
            if int(env_report.get("hot_loop_setenv_count", 0) or 0) > 0:
                reasons.append("Harness retains setenv calls in the persistent fuzz loop.")
            env_shim_evidence["status"] = "success" if not violations else "failed"

    sandbox_evidence = _inspect_harness_filesystem_sandbox(driver)
    if _state_model_requires_filesystem_sandbox(state_model):
        if not sandbox_evidence["has_worker_writable_root"]:
            reasons.append("Harness does not expose a worker-specific writable filesystem root.")
        if not sandbox_evidence["has_shared_readonly_root"]:
            reasons.append("Harness does not expose a shared read-only fixture root.")
        if not sandbox_evidence["has_mode_sensitive_file_remap"]:
            reasons.append("Harness file remapping does not appear to distinguish read and write access.")
    runtime_state_evidence = {
        "pointer_global_sentinel_storage_abuse": _scan_pointer_global_sentinel_storage_abuse(driver),
    }
    if runtime_state_evidence["pointer_global_sentinel_storage_abuse"]:
        reasons.append(
            "Harness writes struct fields through the address of a pointer global; this creates "
            "a startup harness artifact before target execution."
        )
    vulnerability_hook_evidence = _inspect_harness_vulnerability_hooks(driver, state_model, output, inherited_state)
    if vulnerability_hook_evidence.get("required_classes"):
        if not vulnerability_hook_evidence.get("has_sink_report"):
            reasons.append("Harness does not appear to emit FIRMFUZZ_SINK_REPORT observations.")
        missing_hooks = vulnerability_hook_evidence.get("missing_hooks") or []
        if missing_hooks:
            reasons.append("Harness is missing vulnerability observation hooks for: " + ", ".join(missing_hooks))
        missing_rewrites = vulnerability_hook_evidence.get("missing_required_rewrites") or []
        if missing_rewrites:
            reasons.append("Required sink was not rewritten: " + ", ".join(str(item) for item in missing_rewrites[:5]))
        direct = vulnerability_hook_evidence.get("direct_sink_calls_remaining") or []
        if direct:
            reasons.append("Harness source still contains unhooked direct sink calls; direct host side-effect sink remains: " + ", ".join(
                f"{item.get('sink')}@{Path(str(item.get('file'))).name}:{item.get('line')}" for item in direct[:5]
            ))
        static_observations = vulnerability_hook_evidence.get("static_sink_observations") or []
        if static_observations:
            reasons.append("Harness emits fixed sink observations instead of runtime hook evidence.")
        hard_required = any(cls in HARD_HOOK_CLASSES for cls in vulnerability_hook_evidence.get("required_classes") or [])
        if hard_required and vulnerability_hook_evidence.get("validated_hooked_call_count", 0) <= 0:
            reasons.append("Hook rewrite report does not prove any contract-relevant sink callsite was rewritten.")
        if hard_required and not vulnerability_hook_evidence.get("driver_current_input_injected"):
            reasons.append("Harness does not register the current testcase with the shared sink hook runtime.")

    hook_failure = bool(
        (vulnerability_hook_evidence.get("missing_hooks") or [])
        or (vulnerability_hook_evidence.get("missing_required_rewrites") or [])
        or (vulnerability_hook_evidence.get("direct_sink_calls_remaining") or [])
        or (vulnerability_hook_evidence.get("static_sink_observations") or [])
        or (
            any(cls in HARD_HOOK_CLASSES for cls in vulnerability_hook_evidence.get("required_classes") or [])
            and (
                vulnerability_hook_evidence.get("validated_hooked_call_count", 0) <= 0
                or not vulnerability_hook_evidence.get("driver_current_input_injected")
            )
        )
    )
    env_failure = env_shim_evidence.get("required") and env_shim_evidence.get("status") != "success"
    runtime_state_failure = bool(runtime_state_evidence["pointer_global_sentinel_storage_abuse"])
    status = "fail" if output.get("status") in {"failed", "error"} or hook_failure or env_failure or runtime_state_failure else ("warn" if reasons else "pass")
    blocking_findings: List[Dict[str, Any]] = []
    diagnostic_findings: List[Dict[str, Any]] = []
    driver_refs = [str(driver)] if driver else []
    if status == "fail":
        if output.get("status") in {"failed", "error"} or not driver or not Path(str(driver)).expanduser().exists():
            blocking_findings.append(
                _gate_finding(
                    "harness_generation_failed",
                    "Agent5 did not emit a usable fuzzer driver.",
                    "agent5_fuzzer_generator",
                    True,
                    driver_refs,
                )
            )
        if env_failure:
            blocking_findings.append(
                _gate_finding(
                    "env_shim_failed",
                    "The fixed-buffer environment shim failed deterministic validation.",
                    "agent5_fuzzer_generator",
                    True,
                    [str(env_shim_evidence.get("report") or "")],
                )
            )
        if hook_failure:
            code = (
                "static_sink_observation_detected"
                if vulnerability_hook_evidence.get("static_sink_observations")
                else "hook_enforcement_failed"
            )
            blocking_findings.append(
                _gate_finding(
                    code,
                    "Harness sink hooks did not satisfy deterministic side-effect and observation requirements.",
                    "agent5_fuzzer_generator",
                    True,
                    driver_refs + [str(vulnerability_hook_evidence.get("hook_report_path") or "")],
                )
            )
        if runtime_state_failure:
            blocking_findings.append(
                _gate_finding(
                    "pointer_global_sentinel_storage_abuse",
                    "Harness uses the address of a pointer global as backing storage for a struct sentinel.",
                    "agent5_fuzzer_generator",
                    True,
                    driver_refs,
                )
            )
    if ineligible:
        diagnostic_findings.append(
            _gate_finding(
                "upstream_contract_ineligible",
                "The upstream reconstruction is not campaign eligible and cannot be upgraded by Agent5.",
                "agent4_decompiler",
                False,
            )
        )
    return gate_result(
        "harness",
        status,
        reasons=reasons,
        evidence={
            "fuzzer_driver": driver,
            "ineligible_contracts": ineligible,
            "has_firmware_state_model": bool(state_model),
            "filesystem_sandbox": sandbox_evidence,
            "runtime_state_safety": runtime_state_evidence,
            "environment_shim": env_shim_evidence,
            "vulnerability_hooks": vulnerability_hook_evidence,
        },
        blocking_findings=blocking_findings,
        diagnostic_findings=diagnostic_findings,
        failure_domain="harness_safety",
    )


def run_compilation_gate(output: Dict[str, Any], inherited_state: Dict[str, Any]) -> Dict[str, Any]:
    reasons: List[str] = []
    binary_path = str(output.get("binary_path") or "")
    runtime_smoke = output.get("runtime_smoke_check")
    runtime_smoke = runtime_smoke if isinstance(runtime_smoke, dict) else {}
    if output.get("compilation_status") != "success":
        reasons.append(f"Compilation status is {output.get('compilation_status')!r}.")
    if output.get("compilation_status") == "success" and (
        not binary_path or not Path(binary_path).expanduser().exists()
    ):
        reasons.append("Compilation did not emit an existing binary artifact.")
    if runtime_smoke.get("status") == "failed":
        reasons.append("Compiled fuzzer failed the benign runtime smoke check before campaign execution.")
    if output.get("compile_accuracy_status") == "debug_only_semantic_gap":
        reasons.append("Compilation succeeded but semantic gap remains.")
    if output.get("semantic_gap"):
        reasons.append("Compile output carries semantic_gap=true.")
    if not output.get("campaign_eligible", False):
        reasons.append("Compile output is not campaign eligible.")
    reconstruction_fidelity = output.get("reconstruction_fidelity")
    reconstruction_fidelity = reconstruction_fidelity if isinstance(reconstruction_fidelity, dict) else {}
    if reconstruction_fidelity.get("status") == "failed" or reconstruction_fidelity.get("violations"):
        reasons.append("Compile output carries reconstruction fidelity failures.")

    for contract in inherited_state.get("semantic_contracts") or []:
        quality = contract.get("quality", {})
        if quality.get("fidelity") not in CAMPAIGN_FIDELITY:
            reasons.append(f"{contract.get('contract_id')} fidelity is {quality.get('fidelity')}; compile cannot upgrade it.")
        q_fidelity = quality.get("reconstruction_fidelity")
        if isinstance(q_fidelity, dict) and (q_fidelity.get("status") == "failed" or q_fidelity.get("violations")):
            reasons.append(f"{contract.get('contract_id')} reconstruction fidelity failed; compile cannot upgrade it.")

    hard_fail = (
        output.get("compilation_status") in {"failed", "error"}
        or not binary_path
        or (bool(binary_path) and not Path(binary_path).expanduser().exists())
        or output.get("compile_accuracy_status") == "debug_only_semantic_gap"
        or runtime_smoke.get("status") == "failed"
        or not output.get("campaign_eligible", False)
        or bool(output.get("semantic_gap"))
        or reconstruction_fidelity.get("status") == "failed"
        or bool(reconstruction_fidelity.get("violations"))
    )
    blocking_findings: List[Dict[str, Any]] = []
    campaign_block_reason = str(output.get("campaign_block_reason") or "")
    if output.get("compilation_status") in {"failed", "error"}:
        blocking_findings.append(
            _gate_finding(
                "compilation_failed",
                "Agent6 failed to compile or link the fuzzer target.",
                "agent6_compiler",
                True,
                [binary_path] if binary_path else [],
            )
        )
    elif not binary_path or not Path(binary_path).expanduser().exists():
        blocking_findings.append(
            _gate_finding(
                "binary_artifact_missing",
                "Agent6 reported success without an existing binary artifact.",
                "agent6_compiler",
                True,
                [binary_path] if binary_path else [],
            )
        )
    if "hook_enforcement_failed" in campaign_block_reason:
        blocking_findings.append(
            _gate_finding(
                "hook_enforcement_failed",
                "Compilation inherited a failed Agent5 hook enforcement result.",
                "agent5_fuzzer_generator",
                False,
            )
        )
    if runtime_smoke.get("status") == "failed":
        owner = str(runtime_smoke.get("owner_agent") or output.get("required_upstream_agent") or "agent6_compiler")
        blocking_findings.append(
            _gate_finding(
                "runtime_smoke_failed",
                "The compiled fuzzer crashes or times out on a benign one-input smoke run before campaign execution.",
                owner,
                owner == "agent6_compiler",
                [str(runtime_smoke.get("report_path") or ""), binary_path],
            )
        )
    if (
        output.get("compile_accuracy_status") == "debug_only_semantic_gap"
        or output.get("semantic_gap")
        or reconstruction_fidelity.get("status") == "failed"
        or reconstruction_fidelity.get("violations")
    ):
        blocking_findings.append(
            _gate_finding(
                "reconstruction_semantic_gap",
                "Agent6 inherited a reconstruction fidelity or semantic gap that it may not upgrade.",
                "agent4_decompiler",
                False,
            )
        )
    if not output.get("campaign_eligible", False) and not blocking_findings:
        blocking_findings.append(
            _gate_finding(
                "campaign_ineligible",
                "The compiled target lacks deterministic campaign eligibility evidence.",
                "agent4_decompiler",
                False,
            )
        )
    return gate_result(
        "compilation",
        "fail" if hard_fail else ("warn" if reasons else "pass"),
        reasons=reasons,
        evidence={
            "binary_path": output.get("binary_path", ""),
            "compile_accuracy_status": output.get("compile_accuracy_status", ""),
            "campaign_eligible": output.get("campaign_eligible", False),
            "reconstruction_fidelity": reconstruction_fidelity,
            "runtime_smoke_check": runtime_smoke,
        },
        blocking_findings=blocking_findings if hard_fail else [],
        failure_domain="compilation",
    )


def run_campaign_gate(output: Dict[str, Any], inherited_state: Dict[str, Any]) -> Dict[str, Any]:
    """Classify campaign runtime evidence without treating a negative result as failure.

    A completed fuzzing campaign may legitimately produce no vulnerability evidence,
    or may reject an apparent crash as a host-side artifact.  Those outcomes are
    useful measurements, so only unusable runtime artifacts and runner failures
    fail this gate.
    """
    reasons: List[str] = []
    run_status = str(output.get("run_status") or "")
    runtime_report = str(output.get("state_runtime_report") or "")
    crash_report = str(output.get("crash_report") or "")
    evidence = output.get("vulnerability_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    evidence_status = str(output.get("vulnerability_evidence_status") or evidence.get("evidence_status") or "none")

    if output.get("status") not in {"success", "completed"}:
        reasons.append(f"Fuzzer runner status is {output.get('status')!r}.")
    if run_status not in {"completed", "crash_found", "vulnerability_found", "harness_artifact"}:
        reasons.append(f"Fuzzer run_status is {run_status!r}.")
    if not runtime_report or not Path(runtime_report).exists():
        reasons.append("Campaign did not emit a usable state_runtime_report.")
    if not crash_report or not Path(crash_report).exists():
        reasons.append("Campaign did not emit a usable crash_report.")

    hard_fail = bool(reasons)
    if evidence_status in {"rejected", "none", "not_applicable"}:
        reasons.append(
            "Campaign completed without confirmed vulnerability evidence"
            + (f" ({evidence_status})." if evidence_status else ".")
        )

    return gate_result(
        "campaign",
        "fail" if hard_fail else ("warn" if evidence_status in {"rejected", "none", "not_applicable"} else "pass"),
        reasons=reasons,
        evidence={
            "run_status": run_status,
            "runtime_report": runtime_report,
            "crash_report": crash_report,
            "vulnerability_evidence_status": evidence_status,
            "artifact_rejection_reason": evidence.get("artifact_rejection_reason", ""),
            "contract_ids": [str(c.get("contract_id") or "") for c in inherited_state.get("semantic_contracts") or []],
        },
    )


def append_gate(state: Dict[str, Any], result: Dict[str, Any]) -> None:
    result.setdefault("active", True)
    state.setdefault("evidence_gates", []).append(result)
    recompute_gate_summary(state)


def recompute_gate_summary(state: Dict[str, Any]) -> None:
    summary = {"pass": 0, "warn": 0, "fail": 0}
    for gate in state.get("evidence_gates") or []:
        if not isinstance(gate, dict) or gate.get("active", True) is False:
            continue
        status = str(gate.get("status") or "fail")
        if status not in summary:
            status = "fail"
        summary[status] += 1
    state["gate_summary"] = summary
