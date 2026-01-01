"""Bounded symbolic-path contracts and deterministic equivalence checking.

The module deliberately operates on a small, serialisable expression language.
Binary and reconstructed-IR lifters can therefore emit the same artifact without
sharing host addresses or compiler-specific SSA names.  An optional SMT backend
can be added later; the built-in checker is sound: it proves UNSAT only after
canonical identity or exhaustive finite-domain evaluation, and otherwise returns
UNKNOWN rather than guessing.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import time
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple


SCHEMA_VERSION = 1
SYMBOLIC_PATH_CONTRACT_SCHEMA_PATH = Path(__file__).with_name("symbolic_path_contract.schema.json")
DEFAULT_BOUNDS = {
    "max_steps": 4096,
    "loop_unroll": 8,
    "max_string_length": 4096,
    "max_heap_objects": 32,
}
EQUIVALENCE_STATUSES = {
    "bounded_path_equivalent",
    "bounded_path_preserved",
    "semantic_mismatch",
    "unknown_dependency",
    "solver_timeout",
    "unsupported_semantics",
    "infeasible_state_model",
    "not_generated",
}

_COMMUTATIVE = {"add", "mul", "and", "or", "xor", "eq", "ne", "band", "bor", "bxor"}
_OP_ALIASES = {
    "&&": "and",
    "||": "or",
    "!": "not",
    "==": "eq",
    "!=": "ne",
    "+": "add",
    "-": "sub",
    "*": "mul",
    "&": "band",
    "|": "bor",
    "^": "bxor",
    "<": "ult",
    "<=": "ule",
    ">": "ugt",
    ">=": "uge",
    "null": "null_pointer",
}
_NULL_SPELLINGS = {"0", "null", "null_pointer", "nullptr", "(void*)0", "(void *)0"}
_UNRESOLVED_CODES = {
    "unknown_aliasing",
    "unknown_dependency",
    "unresolved_external_summary",
    "unresolved_indirect_call",
    "unverified_loop_bound",
}
_UNSUPPORTED_CODES = {
    "unsupported_semantics",
    "unsupported_instruction",
    "unsupported_operation",
    "unsupported_concurrency",
}


class _Unknown:
    pass


UNKNOWN = _Unknown()


def _pointerish_key(key: Any) -> bool:
    lowered = str(key).lower()
    return (
        lowered in {"pointer", "ptr", "object", "object_id", "handle", "resource", "session_obj"}
        or lowered.endswith(("_ptr", "_pointer", "_object", "_handle"))
    )


def stable_digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def stable_path_id(function_address: str, branch_edges: Sequence[Any], contract_id: str = "") -> str:
    digest = stable_digest(
        {"function_address": str(function_address), "branch_edges": list(branch_edges), "contract_id": contract_id}
    )[:16]
    return f"path_{digest}"


def _json_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_object_reference(value: Any) -> Dict[str, Any]:
    """Map target/host pointer representations to address-independent objects."""
    if value is None or value == 0:
        return {"kind": "null_pointer"}
    if isinstance(value, str):
        compact = " ".join(value.strip().lower().split()).replace("(void *)", "(void*)")
        if compact in _NULL_SPELLINGS:
            return {"kind": "null_pointer"}
        return {"kind": "external_object", "id": value}
    if not isinstance(value, Mapping):
        return {"kind": "external_object", "id": str(value)}

    raw_kind = str(value.get("kind") or value.get("object_kind") or value.get("region") or "external_object")
    kind = {
        "null": "null_pointer",
        "nullptr": "null_pointer",
        "stack": "stack_object",
        "heap": "heap_object",
        "global": "global_object",
        "external": "external_object",
    }.get(raw_kind.lower(), raw_kind.lower())
    if kind == "null_pointer":
        return {"kind": kind}
    result: Dict[str, Any] = {"kind": kind}
    aliases = {
        "function": ("function", "owner"),
        "slot": ("slot", "name"),
        "site": ("site", "allocation_site"),
        "ordinal": ("ordinal", "index"),
        "symbol": ("symbol", "name"),
        "offset": ("offset",),
        "summary": ("summary", "summary_id"),
        "id": ("id", "object_id"),
    }
    for target, sources in aliases.items():
        for source in sources:
            if source in value:
                result[target] = value[source]
                break
    return result


def _const(value: Any, sort: str = "auto", width: Optional[int] = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {"op": "const", "sort": sort, "value": value}
    if width is not None:
        result["width"] = int(width)
    return result


def _const_value(expr: Any) -> Any:
    if isinstance(expr, Mapping) and expr.get("op") == "const":
        return expr.get("value")
    return UNKNOWN


def canonicalize_expression(expr: Any, *, default_width: int = 32, expected_sort: str = "auto") -> Any:
    """Canonicalise the portable SPSC expression language.

    Supported nodes use ``op`` plus ``args`` (or ``left``/``right``), with
    explicit ``var`` and ``const`` nodes.  Unknown extension nodes are retained,
    so the equivalence checker can safely classify them as unsupported.
    """
    if expr is None:
        return _const(canonical_object_reference(None), "pointer", default_width)
    if isinstance(expr, bool):
        return _const(expr, "bool")
    if isinstance(expr, int):
        if expected_sort == "pointer":
            return _const(canonical_object_reference(expr), "pointer", default_width)
        return _const(expr % (1 << default_width), "bv", default_width)
    if isinstance(expr, float):
        return {"op": "unsupported", "kind": "floating_point", "value": expr}
    if isinstance(expr, str):
        compact = " ".join(expr.strip().lower().split()).replace("(void *)", "(void*)")
        if expected_sort == "pointer" and compact in _NULL_SPELLINGS:
            return _const(canonical_object_reference(None), "pointer", default_width)
        if expr.startswith("$"):
            return {"op": "var", "name": expr[1:], "sort": expected_sort, "width": default_width}
        return _const(expr, "string")
    if isinstance(expr, (list, tuple)):
        return [canonicalize_expression(item, default_width=default_width) for item in expr]
    if not isinstance(expr, Mapping):
        return _const(str(expr), "opaque")

    if "op" not in expr:
        if "symbol" in expr and set(expr) <= {"symbol", "sort", "width", "domain", "name"}:
            return {
                "op": "var",
                "name": str(expr.get("symbol") or expr.get("name")),
                "sort": str(expr.get("sort") or expected_sort),
                "width": int(expr.get("width") or default_width),
            }
        if "kind" in expr and str(expr.get("kind")) in {
            "null", "null_pointer", "stack", "stack_object", "heap", "heap_object",
            "global", "global_object", "external", "external_object",
        }:
            return _const(canonical_object_reference(expr), "pointer", int(expr.get("width") or default_width))
        return {
            str(key): canonicalize_expression(
                value,
                default_width=default_width,
                expected_sort="pointer" if _pointerish_key(key) else "auto",
            )
            for key, value in sorted(expr.items(), key=lambda item: str(item[0]))
        }

    op = _OP_ALIASES.get(str(expr.get("op") or "").lower(), str(expr.get("op") or "").lower())
    sort = str(expr.get("sort") or expected_sort or "auto")
    width = int(expr.get("width") or default_width)
    if op in {"var", "symbol", "input"}:
        result = {"op": "var", "name": str(expr.get("name") or expr.get("symbol") or expr.get("id") or "")}
        result["sort"] = sort
        if sort != "bool":
            result["width"] = width
        return result
    if op in {"const", "literal", "bv"}:
        value = expr.get("value")
        if sort == "pointer" or op == "null_pointer":
            value = canonical_object_reference(value)
            sort = "pointer"
        if sort == "bv" and isinstance(value, int):
            value %= 1 << width
        return _const(value, sort, None if sort in {"bool", "string"} else width)
    if op == "null_pointer":
        return _const(canonical_object_reference(None), "pointer", width)
    if op in {"object", "object_ref", "pointer"}:
        return _const(canonical_object_reference(expr.get("value") or expr), "pointer", width)

    raw_args = expr.get("args")
    if raw_args is None:
        raw_args = [expr[key] for key in ("left", "right") if key in expr]
        if not raw_args and "arg" in expr:
            raw_args = [expr["arg"]]
        if not raw_args and "condition" in expr:
            raw_args = [expr.get("condition"), expr.get("then"), expr.get("else")]
    args = [
        canonicalize_expression(arg, default_width=width, expected_sort="pointer" if op in {"is_null"} else "auto")
        for arg in (raw_args or [])
    ]
    if op in _COMMUTATIVE:
        args.sort(key=_json_key)

    values = [_const_value(arg) for arg in args]
    if all(value is not UNKNOWN for value in values):
        folded = _eval_op(op, values, width)
        if folded is not UNKNOWN:
            folded_sort = "bool" if isinstance(folded, bool) else sort
            return _const(folded, folded_sort, None if folded_sort in {"bool", "string"} else width)

    # Safe algebraic identities make common compiler rewrites canonical.
    if op in {"add", "bor", "bxor"} and len(args) == 2:
        for index, value in enumerate(values):
            if value == 0:
                return args[1 - index]
    if op == "sub" and len(args) == 2 and values[1] == 0:
        return args[0]
    if op == "mul" and len(args) == 2:
        for index, value in enumerate(values):
            if value == 1:
                return args[1 - index]
            if value == 0:
                return _const(0, sort, width)
    if op in {"eq", "ule", "uge", "sle", "sge"} and len(args) == 2 and args[0] == args[1]:
        return _const(True, "bool")
    if op in {"ne", "ult", "ugt", "slt", "sgt"} and len(args) == 2 and args[0] == args[1]:
        return _const(False, "bool")
    if op == "not" and len(args) == 1 and isinstance(args[0], Mapping) and args[0].get("op") == "not":
        return args[0].get("args", [UNKNOWN])[0]
    if op in {"and", "or"}:
        identity = True if op == "and" else False
        decisive = not identity
        if decisive in values:
            return _const(decisive, "bool")
        args = [arg for arg, value in zip(args, values) if value is not identity]
        if not args:
            return _const(identity, "bool")
        if len(args) == 1:
            return args[0]

    result = {"op": op, "args": args, "sort": sort}
    if sort not in {"bool", "string"}:
        result["width"] = width
    for key in ("high", "low", "from_width", "signed"):
        if key in expr:
            result[key] = expr[key]
    return result


def _signed(value: int, width: int) -> int:
    sign = 1 << (width - 1)
    value %= 1 << width
    return value - (1 << width) if value & sign else value


def _eval_op(op: str, values: Sequence[Any], width: int) -> Any:
    mask = (1 << width) - 1
    try:
        if op == "not": return not bool(values[0])
        if op == "and": return all(bool(value) for value in values)
        if op == "or": return any(bool(value) for value in values)
        if op == "xor": return bool(values[0]) ^ bool(values[1])
        if op == "eq": return values[0] == values[1]
        if op == "ne": return values[0] != values[1]
        if op == "add": return sum(int(value) for value in values) & mask
        if op == "sub": return (int(values[0]) - int(values[1])) & mask
        if op == "mul": return (int(values[0]) * int(values[1])) & mask
        if op == "band": return int(values[0]) & int(values[1])
        if op == "bor": return int(values[0]) | int(values[1])
        if op == "bxor": return int(values[0]) ^ int(values[1])
        if op == "ult": return int(values[0]) < int(values[1])
        if op == "ule": return int(values[0]) <= int(values[1])
        if op == "ugt": return int(values[0]) > int(values[1])
        if op == "uge": return int(values[0]) >= int(values[1])
        if op == "slt": return _signed(int(values[0]), width) < _signed(int(values[1]), width)
        if op == "sle": return _signed(int(values[0]), width) <= _signed(int(values[1]), width)
        if op == "sgt": return _signed(int(values[0]), width) > _signed(int(values[1]), width)
        if op == "sge": return _signed(int(values[0]), width) >= _signed(int(values[1]), width)
        if op == "ite": return values[1] if bool(values[0]) else values[2]
        if op == "is_null": return values[0] == canonical_object_reference(None)
        if op == "concat":
            result = 0
            part_width = max(1, width // max(1, len(values)))
            for value in values:
                result = (result << part_width) | (int(value) & ((1 << part_width) - 1))
            return result & mask
    except (IndexError, TypeError, ValueError, OverflowError):
        return UNKNOWN
    return UNKNOWN


def _eval(value: Any, model: Mapping[str, Any]) -> Any:
    if isinstance(value, list):
        evaluated = [_eval(item, model) for item in value]
        return UNKNOWN if any(item is UNKNOWN for item in evaluated) else evaluated
    if not isinstance(value, Mapping):
        return value
    op = value.get("op")
    if op == "const":
        return value.get("value")
    if op == "var":
        return model.get(str(value.get("name")), UNKNOWN)
    if op:
        args = [_eval(arg, model) for arg in value.get("args", [])]
        if any(arg is UNKNOWN for arg in args):
            return UNKNOWN
        return _eval_op(str(op), args, int(value.get("width") or 32))
    evaluated = {key: _eval(item, model) for key, item in value.items()}
    return UNKNOWN if any(item is UNKNOWN for item in evaluated.values()) else evaluated


def _conjunction(values: Iterable[Any], width: int) -> Any:
    items = [canonicalize_expression(value, default_width=width, expected_sort="bool") for value in values]
    return canonicalize_expression({"op": "and", "args": items, "sort": "bool"}, default_width=width)


def canonicalize_event(event: Mapping[str, Any], *, pointer_width: int = 32) -> Optional[Dict[str, Any]]:
    if event.get("observable") is False or event.get("non_observable") is True:
        return None
    kind = str(event.get("kind") or event.get("event") or event.get("type") or "call").lower()
    if kind in {"log", "logging", "debug", "debug_counter"}:
        return None
    identity = (
        event.get("identity") or event.get("callee_id") or event.get("sink_id") or event.get("summary_id") or event.get("name")
        or event.get("callee") or event.get("operation") or ""
    )
    result: Dict[str, Any] = {"kind": kind, "identity": str(identity)}
    args = event.get("normalized_args", event.get("args", event.get("arguments", [])))
    result["args"] = [canonicalize_expression(arg, default_width=pointer_width) for arg in (args or [])]
    condition = event.get("condition", True)
    result["condition"] = canonicalize_expression(condition, default_width=pointer_width, expected_sort="bool")
    for key in ("symbol", "offset", "resource_kind", "object_id", "vulnerability_class"):
        if key in event:
            expected = "pointer" if key == "object_id" else "auto"
            result[key] = canonicalize_expression(event[key], default_width=pointer_width, expected_sort=expected)
    return result


def canonical_event_trace(contract: Mapping[str, Any]) -> List[Dict[str, Any]]:
    width = int((contract.get("function") or {}).get("pointer_width") or 32)
    raw: List[Tuple[int, int, Mapping[str, Any]]] = []
    sequence = contract.get("event_trace")
    if isinstance(sequence, list):
        raw = [(int(event.get("order", index)) if isinstance(event, Mapping) else index, index, event)
               for index, event in enumerate(sequence) if isinstance(event, Mapping)]
    else:
        index = 0
        for field, kind in (("call_events", "call"), ("sink_events", "sink"), ("cleanup_events", "cleanup")):
            for event in contract.get(field) or []:
                if not isinstance(event, Mapping):
                    continue
                copied = dict(event)
                copied.setdefault("kind", kind)
                raw.append((int(copied.get("order", index)), index, copied))
                index += 1
    raw.sort(key=lambda item: (item[0], item[1]))
    return [canonical for _, _, event in raw if (canonical := canonicalize_event(event, pointer_width=width))]


def build_symbolic_path_contract(
    function: Mapping[str, Any],
    path_id: str,
    *,
    bounds: Optional[Mapping[str, int]] = None,
    evidence: Optional[Mapping[str, Any]] = None,
    artifact_digests: Optional[Mapping[str, str]] = None,
    **fields: Any,
) -> Dict[str, Any]:
    """Create a complete, JSON-safe SPSC artifact from lifted path fields."""
    merged_bounds = dict(DEFAULT_BOUNDS)
    merged_bounds.update({key: int(value) for key, value in (bounds or {}).items() if key in DEFAULT_BOUNDS})
    function_data = dict(function)
    function_data.setdefault("pointer_width", 32)
    function_data.setdefault("architecture", "unknown")
    contract: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "function": function_data,
        "path_id": str(path_id),
        "bounds": merged_bounds,
        "symbolic_inputs": list(fields.pop("symbolic_inputs", []) or []),
        "initial_state": list(fields.pop("initial_state", []) or []),
        "assumptions": list(fields.pop("assumptions", []) or []),
        "path_condition": list(fields.pop("path_condition", []) or []),
        "symbolic_updates": list(fields.pop("symbolic_updates", []) or []),
        "call_events": list(fields.pop("call_events", []) or []),
        "sink_events": list(fields.pop("sink_events", []) or []),
        "cleanup_events": list(fields.pop("cleanup_events", []) or []),
        "observable_outputs": dict(fields.pop("observable_outputs", {}) or {}),
        "final_state_projection": dict(fields.pop("final_state_projection", {}) or {}),
        "safety_assertions": list(fields.pop("safety_assertions", []) or []),
        "external_summaries": list(fields.pop("external_summaries", []) or []),
        "uncertainties": list(fields.pop("uncertainties", []) or []),
        "evidence": dict(evidence or {}),
    }
    contract.update(fields)
    digests = dict(artifact_digests or {})
    for key, value in contract["evidence"].items():
        if key not in digests and value not in (None, ""):
            digests[key] = stable_digest(value)
    digests.setdefault(
        "binary",
        str(function_data.get("binary_sha256") or stable_digest({"unavailable": True, "function": function_data})),
    )
    digests.setdefault(
        "source",
        stable_digest(contract["evidence"].get("source", {"unavailable": True, "path_id": path_id})),
    )
    digests.setdefault(
        "normalized_ir",
        stable_digest(
            contract["evidence"].get(
                "normalized_ir",
                {
                    "path_condition": contract["path_condition"],
                    "symbolic_updates": contract["symbolic_updates"],
                    "observable_outputs": contract["observable_outputs"],
                    "final_state_projection": contract["final_state_projection"],
                },
            )
        ),
    )
    digests.setdefault("summaries", stable_digest(contract["external_summaries"]))
    digests["contract"] = stable_digest({key: value for key, value in contract.items() if key != "artifact_digests"})
    contract["artifact_digests"] = digests
    return contract


def validate_symbolic_path_contract(contract: Mapping[str, Any]) -> List[str]:
    errors: List[str] = []
    if contract.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported_schema_version")
    function = contract.get("function")
    if not isinstance(function, Mapping) or not (function.get("name") or function.get("address")):
        errors.append("function_identity_missing")
    if not str(contract.get("path_id") or ""):
        errors.append("path_id_missing")
    bounds = contract.get("bounds")
    if not isinstance(bounds, Mapping):
        errors.append("bounds_missing")
    else:
        for key in DEFAULT_BOUNDS:
            if not isinstance(bounds.get(key), int) or int(bounds[key]) <= 0:
                errors.append(f"invalid_bound:{key}")
    for field in (
        "symbolic_inputs", "initial_state", "assumptions", "path_condition", "symbolic_updates",
        "call_events", "sink_events", "cleanup_events", "safety_assertions", "external_summaries", "uncertainties",
    ):
        if not isinstance(contract.get(field), list):
            errors.append(f"invalid_list:{field}")
    for field in ("observable_outputs", "final_state_projection", "evidence", "artifact_digests"):
        if not isinstance(contract.get(field), Mapping):
            errors.append(f"invalid_object:{field}")
    digests = contract.get("artifact_digests")
    if isinstance(digests, Mapping):
        expected = stable_digest({key: value for key, value in contract.items() if key != "artifact_digests"})
        if digests.get("contract") != expected:
            errors.append("contract_digest_mismatch")
    return errors


def write_symbolic_path_contract(contract: Mapping[str, Any], path: str | Path) -> str:
    errors = validate_symbolic_path_contract(contract)
    if errors:
        raise ValueError("invalid symbolic path contract: " + ", ".join(errors))
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(contract, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(destination)


def load_symbolic_path_contract(value: Mapping[str, Any] | str | Path) -> Dict[str, Any]:
    if isinstance(value, Mapping):
        return deepcopy(dict(value))
    return json.loads(Path(value).read_text(encoding="utf-8"))


def _normalise_contract(contract: Mapping[str, Any]) -> Dict[str, Any]:
    width = int((contract.get("function") or {}).get("pointer_width") or 32)
    return {
        "assumptions": _conjunction(contract.get("assumptions") or [True], width),
        "path_condition": _conjunction(contract.get("path_condition") or [True], width),
        "observable_outputs": canonicalize_expression(contract.get("observable_outputs") or {}, default_width=width),
        "final_state_projection": canonicalize_expression(contract.get("final_state_projection") or {}, default_width=width),
        "event_trace": canonical_event_trace(contract),
        "safety": _conjunction(contract.get("safety_assertions") or [True], width),
    }


def _uncertainty_status(*contracts: Mapping[str, Any]) -> Optional[str]:
    codes: set[str] = set()
    for contract in contracts:
        for item in contract.get("uncertainties") or []:
            code = str(item.get("code") or item.get("kind") or "") if isinstance(item, Mapping) else str(item)
            if code:
                codes.add(code.lower())
        for summary in contract.get("external_summaries") or []:
            if isinstance(summary, Mapping) and str(summary.get("soundness_level") or "sound").lower() in {
                "unknown", "missing", "unsound", "unresolved",
            }:
                codes.add("unresolved_external_summary")
    if codes & _UNSUPPORTED_CODES:
        return "unsupported_semantics"
    if codes & _UNRESOLVED_CODES:
        return "unknown_dependency"
    return None


def _summary_signature(contract: Mapping[str, Any]) -> List[Any]:
    signatures: List[Any] = []
    for summary in contract.get("external_summaries") or []:
        if isinstance(summary, Mapping):
            signatures.append(
                {
                    "id": summary.get("summary_id", summary.get("id", summary.get("name"))),
                    "version": summary.get("version"),
                    "digest": summary.get("digest"),
                    "soundness_level": summary.get("soundness_level", "sound"),
                }
            )
        else:
            signatures.append(str(summary))
    return sorted(signatures, key=_json_key)


def _variables(contracts: Sequence[Mapping[str, Any]], normalised: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    variables: Dict[str, Dict[str, Any]] = {}
    for contract in contracts:
        for item in contract.get("symbolic_inputs") or []:
            if isinstance(item, str):
                variables.setdefault(item, {"name": item, "sort": "bv", "width": 32})
            elif isinstance(item, Mapping):
                name = str(item.get("name") or item.get("symbol") or item.get("id") or "")
                if name:
                    variables[name] = dict(item)

    def visit(value: Any) -> None:
        if isinstance(value, Mapping):
            if value.get("op") == "var":
                name = str(value.get("name") or "")
                variables.setdefault(name, dict(value))
            for item in value.values():
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)

    for value in normalised:
        visit(value)
    return variables


def _domain(spec: Mapping[str, Any]) -> Tuple[List[Any], bool]:
    explicit = spec.get("values") or spec.get("domain")
    if isinstance(explicit, list) and explicit:
        return list(explicit), True
    sort = str(spec.get("sort") or "bv")
    width = int(spec.get("width") or 32)
    if sort == "bool":
        return [False, True], True
    if sort == "pointer":
        return [canonical_object_reference(None), {"kind": "heap_object", "site": "witness", "ordinal": 0}], False
    if sort == "string":
        return ["", "A", "%s", ";"], False
    if width <= 8:
        return list(range(1 << width)), True
    mask = (1 << width) - 1
    values = [0, 1, mask, 1 << (width - 1), (1 << (width - 1)) - 1]
    if isinstance(spec.get("minimum"), int): values.append(int(spec["minimum"]) & mask)
    if isinstance(spec.get("maximum"), int): values.append(int(spec["maximum"]) & mask)
    return list(dict.fromkeys(values)), False


def _models(variables: Mapping[str, Mapping[str, Any]], limit: int = 4096) -> Tuple[Iterator[Dict[str, Any]], bool]:
    names = sorted(variables)
    domains: List[List[Any]] = []
    exhaustive = True
    combinations = 1
    for name in names:
        values, complete = _domain(variables[name])
        domains.append(values)
        exhaustive = exhaustive and complete
        combinations *= len(values)
    if combinations > limit:
        exhaustive = False

    def iterator() -> Iterator[Dict[str, Any]]:
        if not names:
            yield {}
            return
        for index, values in enumerate(itertools.product(*domains)):
            if index >= limit:
                break
            yield dict(zip(names, values))

    return iterator(), exhaustive and combinations <= limit


def _first_difference(left: Any, right: Any, path: str = "") -> Optional[Dict[str, Any]]:
    if left == right:
        return None
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        for key in sorted(set(left) | set(right)):
            difference = _first_difference(
                left.get(key, "<missing>"),
                right.get(key, "<missing>"),
                f"{path}.{key}" if path else key,
            )
            if difference:
                return difference
    elif isinstance(left, list) and isinstance(right, list):
        for index in range(max(len(left), len(right))):
            lvalue = left[index] if index < len(left) else "<missing>"
            rvalue = right[index] if index < len(right) else "<missing>"
            difference = _first_difference(lvalue, rvalue, f"{path}[{index}]")
            if difference:
                return difference
    return {"location": path or "value", "original_value": left, "reconstructed_value": right}


def _materialize_trace(value: Any) -> Any:
    if not isinstance(value, list):
        return value
    trace = []
    for event in value:
        if not isinstance(event, Mapping):
            trace.append(event)
            continue
        condition = event.get("condition", True)
        if condition is False:
            continue
        copied = dict(event)
        copied.pop("condition", None)
        trace.append(copied)
    return trace


def _check_model(original: Mapping[str, Any], reconstructed: Mapping[str, Any], model: Mapping[str, Any], preservation: bool) -> Optional[Dict[str, Any]]:
    assumptions = _eval(original["assumptions"], model)
    if assumptions is UNKNOWN:
        return {"_unknown": True}
    if not assumptions:
        return None
    pc_o = _eval(original["path_condition"], model)
    pc_r = _eval(reconstructed["path_condition"], model)
    if pc_o is UNKNOWN or pc_r is UNKNOWN:
        return {"_unknown": True}
    domain_mismatch = bool(pc_o and not pc_r) if preservation else bool(pc_o) != bool(pc_r)
    if domain_mismatch:
        return {
            "kind": "path_domain",
            "first_divergent_event": {"kind": "path_condition"},
            "original_value": pc_o,
            "reconstructed_value": pc_r,
        }
    if not (pc_o and pc_r):
        return None
    evaluation_unknown = False
    for field, kind in (
        ("observable_outputs", "observable"),
        ("final_state_projection", "state"),
        ("event_trace", "event_trace"),
    ):
        left = _eval(original[field], model)
        right = _eval(reconstructed[field], model)
        if left is UNKNOWN or right is UNKNOWN:
            evaluation_unknown = True
            continue
        if field == "event_trace":
            left = _materialize_trace(left)
            right = _materialize_trace(right)
        difference = _first_difference(left, right)
        if difference:
            difference.update({"kind": kind, "first_divergent_event": {"kind": kind, "location": difference["location"]}})
            return difference
    safe = _eval(reconstructed["safety"], model)
    if safe is False:
        return {
            "kind": "safety",
            "first_divergent_event": {"kind": "safety_assertion"},
            "original_value": True,
            "reconstructed_value": False,
        }
    if safe is UNKNOWN or evaluation_unknown:
        return {"_unknown": True}
    return None


def _structurally_equal(original: Mapping[str, Any], reconstructed: Mapping[str, Any], preservation: bool) -> bool:
    if original["observable_outputs"] != reconstructed["observable_outputs"]:
        return False
    if original["final_state_projection"] != reconstructed["final_state_projection"]:
        return False
    if original["event_trace"] != reconstructed["event_trace"]:
        return False
    if reconstructed["safety"] != _const(True, "bool"):
        return False
    if original["path_condition"] == reconstructed["path_condition"]:
        return True
    return False


def _result(
    equivalence_status: str,
    solver_result: str,
    original_contract: Any,
    reconstructed_contract: Any,
    original: Mapping[str, Any],
    reconstructed: Mapping[str, Any],
    started: float,
    *,
    counterexample: Optional[Dict[str, Any]] = None,
    unverified: Optional[List[str]] = None,
) -> Dict[str, Any]:
    formula_descriptor = {
        "assumptions": "A_original",
        "path_domain": "PC_original => PC_reconstructed" if equivalence_status == "bounded_path_preserved" else "PC_original xor PC_reconstructed",
        "observables": "PC_original and PC_reconstructed and O_original != O_reconstructed",
        "state": "PC_original and PC_reconstructed and P(F_original) != P(F_reconstructed)",
        "events": "PC_original and PC_reconstructed and alpha(E_original) != alpha(E_reconstructed)",
        "safety": "PC_original and PC_reconstructed and not Safe_reconstructed",
    }
    return {
        "status": "pass" if equivalence_status in {"bounded_path_equivalent", "bounded_path_preserved"} else "fail",
        "equivalence_status": equivalence_status,
        "solver_result": solver_result,
        "original_contract": str(original_contract) if not isinstance(original_contract, Mapping) else "inline",
        "reconstructed_contract": str(reconstructed_contract) if not isinstance(reconstructed_contract, Mapping) else "inline",
        "path_id": str(original.get("path_id") or ""),
        "bounds": dict(original.get("bounds") or {}),
        "verified_obligations": [] if counterexample or unverified else [
            "path_domain", "observable_outputs", "state_projection", "effect_trace", "safety"
        ],
        "unverified_obligations": list(unverified or []),
        "counterexample": counterexample,
        "solver_time_seconds": round(time.monotonic() - started, 6),
        "solver_backend": "builtin_bounded_model_checker",
        "mismatch_formula": formula_descriptor,
        "formula_digest": stable_digest(formula_descriptor),
        "artifact_digests": {
            "original": dict(original.get("artifact_digests") or {}),
            "reconstructed": dict(reconstructed.get("artifact_digests") or {}),
        },
    }


def write_counterexample(result: Mapping[str, Any], path: str | Path) -> str:
    """Persist a SAT model as a deterministic regression input/state artifact."""
    counterexample = result.get("counterexample")
    if not isinstance(counterexample, Mapping):
        raise ValueError("equivalence result has no counterexample")
    artifact = {
        "schema_version": 1,
        "equivalence_status": result.get("equivalence_status"),
        "path_id": result.get("path_id"),
        "input_model": dict(counterexample.get("input_model") or {}),
        "initial_state_model": dict(counterexample.get("initial_state_model") or {}),
        "first_divergent_event": counterexample.get("first_divergent_event"),
        "original_value": counterexample.get("original_value"),
        "reconstructed_value": counterexample.get("reconstructed_value"),
        "artifact_digests": result.get("artifact_digests"),
    }
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(destination)


def check_bounded_semantic_equivalence(
    original_contract: Mapping[str, Any] | str | Path,
    reconstructed_contract: Mapping[str, Any] | str | Path,
    *,
    preservation_only: bool = False,
    timeout_seconds: float = 10.0,
    max_models: int = 4096,
) -> Dict[str, Any]:
    """Check the bounded observational equivalence formula for one path pair."""
    started = time.monotonic()
    try:
        original = load_symbolic_path_contract(original_contract)
        reconstructed = load_symbolic_path_contract(reconstructed_contract)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        placeholder = {"path_id": "", "bounds": {}, "artifact_digests": {}}
        return _result("not_generated", "unknown", original_contract, reconstructed_contract, placeholder, placeholder, started,
                       unverified=[f"artifact_load_error:{exc}"])

    errors = [f"original:{item}" for item in validate_symbolic_path_contract(original)]
    errors += [f"reconstructed:{item}" for item in validate_symbolic_path_contract(reconstructed)]
    if errors:
        return _result("unsupported_semantics", "unknown", original_contract, reconstructed_contract, original, reconstructed,
                       started, unverified=errors)
    if original.get("path_id") != reconstructed.get("path_id"):
        return _result("unsupported_semantics", "unknown", original_contract, reconstructed_contract, original, reconstructed,
                       started, unverified=["path_correspondence_failed"])
    if original.get("bounds") != reconstructed.get("bounds"):
        return _result("unsupported_semantics", "unknown", original_contract, reconstructed_contract, original, reconstructed,
                       started, unverified=["bound_mismatch"])
    uncertainty = _uncertainty_status(original, reconstructed)
    if uncertainty:
        return _result(uncertainty, "unknown", original_contract, reconstructed_contract, original, reconstructed, started,
                       unverified=[uncertainty])
    if _summary_signature(original) != _summary_signature(reconstructed):
        return _result("unknown_dependency", "unknown", original_contract, reconstructed_contract, original, reconstructed,
                       started, unverified=["external_summary_mismatch"])

    normal_o = _normalise_contract(original)
    normal_r = _normalise_contract(reconstructed)
    if _structurally_equal(normal_o, normal_r, preservation_only):
        status = "bounded_path_preserved" if preservation_only else "bounded_path_equivalent"
        result = _result(status, "unsat", original_contract, reconstructed_contract, original, reconstructed, started)
        result["proof_method"] = "canonical_identity"
        return result

    variables = _variables([original, reconstructed], [normal_o, normal_r])
    models, exhaustive = _models(variables, max_models)
    evaluation_unknown = False
    for model in models:
        if time.monotonic() - started > timeout_seconds:
            return _result("solver_timeout", "timeout", original_contract, reconstructed_contract, original, reconstructed,
                           started, unverified=["solver_timeout"])
        mismatch = _check_model(normal_o, normal_r, model, preservation_only)
        if mismatch and mismatch.get("_unknown"):
            evaluation_unknown = True
            continue
        if mismatch:
            mismatch["input_model"] = dict(model)
            mismatch["initial_state_model"] = {}
            result = _result("semantic_mismatch", "sat", original_contract, reconstructed_contract, original, reconstructed,
                             started, counterexample=mismatch)
            result["proof_method"] = "bounded_model_evaluation"
            return result
    if exhaustive and not evaluation_unknown:
        status = "bounded_path_preserved" if preservation_only else "bounded_path_equivalent"
        result = _result(status, "unsat", original_contract, reconstructed_contract, original, reconstructed, started)
        result["proof_method"] = "exhaustive_finite_domain"
        return result
    return _result("unsupported_semantics", "unknown", original_contract, reconstructed_contract, original, reconstructed,
                   started, unverified=["smt_backend_required_for_non_identical_large_domain_formula"])


def run_symbolic_equivalence_gate(
    pairs: Sequence[Mapping[str, Any]], *, timeout_seconds: float = 10.0, max_models: int = 4096
) -> Dict[str, Any]:
    """Run and aggregate all contract-relevant original/reconstruction pairs."""
    results: List[Dict[str, Any]] = []
    for pair in pairs:
        original = pair.get("original_contract", pair.get("original"))
        reconstructed = pair.get("reconstructed_contract", pair.get("reconstructed"))
        if original is None or reconstructed is None:
            results.append({
                "status": "fail", "equivalence_status": "not_generated", "solver_result": "unknown",
                "path_id": str(pair.get("path_id") or ""), "verified_obligations": [],
                "unverified_obligations": ["contract_pair_missing"], "counterexample": None,
            })
            continue
        result = check_bounded_semantic_equivalence(
            original, reconstructed,
            preservation_only=bool(pair.get("preservation_only")),
            timeout_seconds=float(pair.get("timeout_seconds") or timeout_seconds),
            max_models=int(pair.get("max_models") or max_models),
        )
        if pair.get("contract_id"):
            result["contract_id"] = str(pair["contract_id"])
        results.append(result)
    statuses = [str(result.get("equivalence_status") or "not_generated") for result in results]
    if statuses and all(status == "bounded_path_equivalent" for status in statuses):
        aggregate = "bounded_path_equivalent"
    elif statuses and all(status in {"bounded_path_equivalent", "bounded_path_preserved"} for status in statuses):
        aggregate = "bounded_path_preserved"
    elif "semantic_mismatch" in statuses:
        aggregate = "semantic_mismatch"
    elif "solver_timeout" in statuses:
        aggregate = "solver_timeout"
    elif "unknown_dependency" in statuses:
        aggregate = "unknown_dependency"
    elif "unsupported_semantics" in statuses:
        aggregate = "unsupported_semantics"
    else:
        aggregate = "not_generated"
    return {
        "status": "pass" if aggregate == "bounded_path_equivalent" else "fail",
        "equivalence_status": aggregate,
        "results": results,
        "verified_path_ids": [result.get("path_id") for result in results if result.get("equivalence_status") == "bounded_path_equivalent"],
        "unverified_path_ids": [result.get("path_id") for result in results if result.get("equivalence_status") != "bounded_path_equivalent"],
        "counterexample": next((result.get("counterexample") for result in results if result.get("counterexample")), None),
    }


def apply_symbolic_equivalence_results(
    contract: Dict[str, Any], results: Sequence[Mapping[str, Any]], *, required: Optional[bool] = None
) -> Dict[str, Any]:
    """Make deterministic SPSC evidence authoritative for contract eligibility."""
    quality = contract.setdefault("quality", {})
    refs = list(contract.get("symbolic_path_contract_refs") or [])
    relevant = [result for result in results if isinstance(result, Mapping)]
    if required is None:
        required = bool(refs or relevant)
    statuses = [str(result.get("equivalence_status") or "not_generated") for result in relevant]
    verified = [str(result.get("path_id") or "") for result in relevant if result.get("equivalence_status") == "bounded_path_equivalent"]
    unverified = [str(result.get("path_id") or "") for result in relevant if result.get("equivalence_status") != "bounded_path_equivalent"]
    if required and refs and len(relevant) < len(refs):
        unverified.extend([f"missing_result_{index}" for index in range(len(relevant), len(refs))])

    if required and relevant and not unverified and (not refs or len(relevant) >= len(refs)):
        status = "bounded_path_equivalent"
    elif "semantic_mismatch" in statuses:
        status = "semantic_mismatch"
    elif "solver_timeout" in statuses:
        status = "solver_timeout"
    elif "unknown_dependency" in statuses:
        status = "unknown_dependency"
    elif "unsupported_semantics" in statuses:
        status = "unsupported_semantics"
    elif "bounded_path_preserved" in statuses:
        status = "bounded_path_preserved"
    else:
        status = "not_generated"

    quality["bounded_semantic_equivalence"] = status
    quality["verified_symbolic_paths"] = verified
    quality["unverified_symbolic_paths"] = list(dict.fromkeys(unverified))
    if required and status != "bounded_path_equivalent":
        quality["campaign_eligible"] = False
        reason = f"Symbolic path equivalence is {status}; all contract-relevant paths must be bounded_path_equivalent."
        if reason not in quality.setdefault("reasons", []):
            quality["reasons"].append(reason)
    by_path = {
        str(result.get("path_id") or ""): str(result.get("equivalence_status") or "not_generated")
        for result in relevant
    }
    for obligation in contract.get("symbolic_path_obligations") or []:
        if not isinstance(obligation, dict):
            continue
        obligation_path = str(obligation.get("path_id") or "")
        if obligation_path and obligation_path in by_path:
            obligation["status"] = by_path[obligation_path]
        elif status == "bounded_path_equivalent" and not obligation_path:
            obligation["status"] = status
    return {"required": bool(required), "status": status, "verified": verified, "unverified": quality["unverified_symbolic_paths"]}


# Backwards-friendly public aliases used by runners and artifact tools.
compare_symbolic_path_contracts = check_bounded_semantic_equivalence
validate_spsc = validate_symbolic_path_contract
create_spsc = build_symbolic_path_contract
run_equivalence_gate = run_symbolic_equivalence_gate
