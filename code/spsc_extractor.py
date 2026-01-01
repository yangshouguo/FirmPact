"""Lightweight SPSC extraction from decompiler-style C sources.

This module builds a contract-relevant SPSC projection: whether the selected
sink event is reachable under a bounded, normalized branch predicate. It is
intended for the Phase02/Phase03 semantic gate, not as a full C symbolic
executor.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, AbstractSet

from symbolic_contracts import (
    build_symbolic_path_contract,
    stable_digest,
    stable_path_id,
    write_counterexample,
    write_symbolic_path_contract,
)


EXTRACTOR_VERSION = 1
DEFAULT_SPSC_BOUNDS = {
    "max_steps": 4096,
    "loop_unroll": 8,
    "max_string_length": 4096,
    "max_heap_objects": 32,
}
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TOKEN_RE = re.compile(
    r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'"
    r"|0x[0-9A-Fa-f]+|\d+|[A-Za-z_][A-Za-z0-9_]*"
    r"|==|!=|<=|>=|&&|\|\||->|\+\+|--|[{}()\[\];:,?~!<>+\-*/%&|^=.]"
)
_CONTROL_CALLEES = {"if", "while", "for", "switch", "return", "sizeof"}


@dataclass(frozen=True)
class Token:
    value: str
    pos: int


@dataclass
class Stmt:
    kind: str
    pos: int
    text: str = ""
    name: str = ""
    cond: Optional[List[Token]] = None
    body: Optional[List["Stmt"]] = None
    then_branch: Optional["Stmt"] = None
    else_branch: Optional["Stmt"] = None
    case_value: Optional[str] = None  # stripped value for case labels (None for default)
    case_raw: Optional[str] = None    # original raw token text, preserved for switch desugaring


def _strip_comments(text: str) -> str:
    result: List[str] = []
    i = 0
    in_string: Optional[str] = None
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < len(text):
                result.append(text[i + 1])
                i += 2
                continue
            if ch == in_string:
                in_string = None
            i += 1
            continue
        if ch in {"'", '"'}:
            in_string = ch
            result.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            result.append(" ")
            result.append(" ")
            i += 2
            while i < len(text) and text[i] != "\n":
                result.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            result.append(" ")
            result.append(" ")
            i += 2
            while i + 1 < len(text) and not (text[i] == "*" and text[i + 1] == "/"):
                result.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i + 1 < len(text):
                result.append(" ")
                result.append(" ")
                i += 2
            continue
        result.append(ch)
        i += 1
    return "".join(result)


def _tokens(text: str) -> List[Token]:
    masked = _strip_comments(text)
    return [Token(match.group(0), match.start()) for match in _TOKEN_RE.finditer(masked)]


def _match_balanced(tokens: Sequence[Token], index: int, opener: str, closer: str) -> int:
    depth = 0
    for i in range(index, len(tokens)):
        if tokens[i].value == opener:
            depth += 1
        elif tokens[i].value == closer:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _token_text(tokens: Sequence[Token]) -> str:
    return " ".join(token.value for token in tokens)


def _sanitize(value: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]+", "_", value.strip().lower()).strip("_")
    return clean or "value"


class _Parser:
    def __init__(self, tokens: Sequence[Token]):
        self.tokens = list(tokens)
        self.index = 0

    def parse_block(self) -> List[Stmt]:
        if self._peek() == "{":
            self.index += 1
        result: List[Stmt] = []
        while self.index < len(self.tokens) and self._peek() != "}":
            stmt = self.parse_statement()
            if stmt is not None:
                result.append(stmt)
            else:
                self.index += 1
        if self._peek() == "}":
            self.index += 1
        return result

    def parse_statement(self) -> Optional[Stmt]:
        value = self._peek()
        if value is None:
            return None
        if value == ";":
            self.index += 1
            return None
        if value == "{":
            pos = self.tokens[self.index].pos
            return Stmt(kind="block", pos=pos, body=self.parse_block())
        if value == "if":
            return self._parse_if()
        if value in {"while", "for"}:
            return self._parse_loop(value)
        if value == "do":
            return self._parse_do_loop()
        if value == "switch":
            return self._parse_switch()
        if value == "goto":
            return self._parse_goto()
        if value == "return":
            return self._parse_return()
        if self._is_label():
            name = self.tokens[self.index].value
            pos = self.tokens[self.index].pos
            self.index += 2
            return Stmt(kind="label", pos=pos, name=name, text=name + ":")
        if value in {"case", "default"}:
            pos = self.tokens[self.index].pos
            self.index += 1  # skip 'case' or 'default'
            # Capture the case value token(s) before the colon
            case_value: Optional[str] = None
            value_start = self.index
            while self.index < len(self.tokens) and self._peek() != ":":
                self.index += 1
            case_raw: Optional[str] = None
            if value_start < self.index:
                case_tokens = self.tokens[value_start:self.index]
                raw = _token_text(case_tokens).strip()
                if raw and raw != "default":
                    case_raw = raw
                    # Normalise: strip quotes, keep the literal value
                    if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
                        case_value = raw[1:-1]
                    else:
                        case_value = raw
            if self._peek() == ":":
                self.index += 1
            label_name = f"switch_{pos}"
            return Stmt(kind="label", pos=pos, name=label_name, text=value + ":",
                        case_value=case_value if value == "case" else "default",
                        case_raw=case_raw if value == "case" else None)
        return self._parse_simple()

    def _parse_if(self) -> Stmt:
        pos = self.tokens[self.index].pos
        self.index += 1
        cond = self._consume_parenthesized()
        then_branch = self.parse_statement() or Stmt(kind="empty", pos=pos)
        else_branch = None
        if self._peek() == "else":
            self.index += 1
            else_branch = self.parse_statement() or Stmt(kind="empty", pos=pos)
        return Stmt(kind="if", pos=pos, cond=cond, then_branch=then_branch, else_branch=else_branch)

    def _parse_loop(self, kind: str) -> Stmt:
        pos = self.tokens[self.index].pos
        self.index += 1
        cond = self._consume_parenthesized()
        body = self.parse_statement() or Stmt(kind="empty", pos=pos)
        return Stmt(kind="loop", pos=pos, name=kind, cond=cond, then_branch=body)

    def _parse_do_loop(self) -> Stmt:
        pos = self.tokens[self.index].pos
        self.index += 1
        body = self.parse_statement() or Stmt(kind="empty", pos=pos)
        cond: List[Token] = []
        if self._peek() == "while":
            self.index += 1
            cond = self._consume_parenthesized()
        if self._peek() == ";":
            self.index += 1
        return Stmt(kind="loop", pos=pos, name="do", cond=cond, then_branch=body)

    def _parse_switch(self) -> Stmt:
        pos = self.tokens[self.index].pos
        self.index += 1
        cond = self._consume_parenthesized()
        body_stmt = self.parse_statement() or Stmt(kind="empty", pos=pos)
        return Stmt(kind="switch", pos=pos, cond=cond, then_branch=body_stmt)

    def _parse_goto(self) -> Stmt:
        pos = self.tokens[self.index].pos
        self.index += 1
        name = self.tokens[self.index].value if self.index < len(self.tokens) else ""
        while self.index < len(self.tokens) and self._peek() != ";":
            self.index += 1
        if self._peek() == ";":
            self.index += 1
        return Stmt(kind="goto", pos=pos, name=name, text=f"goto {name};")

    def _parse_return(self) -> Stmt:
        pos = self.tokens[self.index].pos
        start = self.index
        self._skip_until_statement_end()
        return Stmt(kind="return", pos=pos, text=_token_text(self.tokens[start:self.index]))

    def _parse_simple(self) -> Stmt:
        pos = self.tokens[self.index].pos
        start = self.index
        self._skip_until_statement_end()
        return Stmt(kind="simple", pos=pos, text=_token_text(self.tokens[start:self.index]))

    def _consume_parenthesized(self) -> List[Token]:
        if self._peek() != "(":
            return []
        end = _match_balanced(self.tokens, self.index, "(", ")")
        if end < 0:
            return []
        inner = self.tokens[self.index + 1:end]
        self.index = end + 1
        return list(inner)

    def _skip_until_statement_end(self) -> None:
        paren = bracket = 0
        while self.index < len(self.tokens):
            value = self.tokens[self.index].value
            self.index += 1
            if value == "(":
                paren += 1
            elif value == ")":
                paren = max(0, paren - 1)
            elif value == "[":
                bracket += 1
            elif value == "]":
                bracket = max(0, bracket - 1)
            elif value == ";" and paren == 0 and bracket == 0:
                break
            elif value == "}" and paren == 0 and bracket == 0:
                self.index -= 1
                break

    def _is_label(self) -> bool:
        if self.index + 1 >= len(self.tokens):
            return False
        name = self.tokens[self.index].value
        return bool(_IDENT_RE.match(name)) and self.tokens[self.index + 1].value == ":" and name not in {"case", "default"}

    def _peek(self) -> Optional[str]:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index].value


class _CFG:
    def __init__(self):
        self.nodes: Dict[int, Dict[str, Any]] = {}
        self.labels: Dict[str, int] = {}
        self.gotos: List[Tuple[int, str]] = []
        self.next_id = 1
        self.entry = 0

    def add(self, kind: str, stmt: Optional[Stmt] = None, **fields: Any) -> int:
        node_id = self.next_id
        self.next_id += 1
        self.nodes[node_id] = {
            "kind": kind,
            "pos": int(stmt.pos if stmt else fields.pop("pos", 0)),
            "text": stmt.text if stmt else "",
            "succ": [],
            **fields,
        }
        return node_id


def _desugar_switch(switch_stmt: Stmt) -> Stmt:
    """Convert a switch statement into an equivalent if-else-if chain.

    Each ``case VALUE:`` becomes ``if (SWITCH_EXPR == VALUE)`` and
    ``default:`` becomes the final ``else`` branch.  Case fall-through is
    modelled conservatively by concatenating bodies, and ``break`` is
    represented by a ``goto`` to the synthetic post-switch label.

    Returns the original statement unchanged when no case labels are found.
    """
    body = switch_stmt.then_branch
    if body is None or body.kind != "block" or not body.body:
        return switch_stmt

    switch_cond = switch_stmt.cond or []
    switch_var_text = _token_text(switch_cond)

    # Collect case groups: each group is (case_value_or_None_for_default, case_raw_or_None, [body_stmts])
    groups: List[Tuple[Optional[str], Optional[str], List[Stmt]]] = []
    current_value: Optional[str] = None
    current_raw: Optional[str] = None
    current_body: List[Stmt] = []
    for stmt in body.body:
        if stmt.kind == "label" and stmt.case_value is not None:
            if current_body or current_value is not None:
                groups.append((current_value, current_raw, current_body))
            current_value = stmt.case_value if stmt.case_value != "default" else None
            current_raw = stmt.case_raw if stmt.case_value != "default" else None
            current_body = []
            continue
        current_body.append(stmt)
    groups.append((current_value, current_raw, current_body))

    if len(groups) <= 1 and groups[0][0] is None:
        return switch_stmt  # no meaningful case values

    # Build nested if-else chain from the last case backwards
    post_label = f"switch_exit_{switch_stmt.pos}"
    result: Optional[Stmt] = None

    for case_value, case_raw, case_body in reversed(groups):
        # Create goto to post-switch label at end of case body (simulates break)
        goto_exit = Stmt(kind="goto", pos=switch_stmt.pos, name=post_label,
                         text=f"goto {post_label};")
        wrapped_body = list(case_body) + [goto_exit]

        if case_value is None:
            # default case: just the body (else branch, no condition)
            block = Stmt(kind="block", pos=switch_stmt.pos, body=wrapped_body)
            if result is None:
                result = block
            else:
                result = Stmt(kind="if", pos=switch_stmt.pos,
                              cond=[Token("1", switch_stmt.pos)],
                              then_branch=block, else_branch=result)
        else:
            # Build condition: SWITCH_VAR == CASE_VALUE
            cond_tokens = list(switch_cond) if switch_cond else []
            cond_tokens.append(Token("==", switch_stmt.pos))
            # Use the original raw token text to preserve numeric/char/string
            # literal distinction.  Fall back to quoting case_value for
            # identifiers that lack an explicit literal form.
            raw_value = case_raw if case_raw else f'"{case_value}"'
            cond_tokens.append(Token(raw_value, switch_stmt.pos))
            case_block = Stmt(kind="block", pos=switch_stmt.pos, body=wrapped_body)
            result = Stmt(kind="if", pos=switch_stmt.pos, cond=cond_tokens,
                          then_branch=case_block, else_branch=result)

    label_stmt = Stmt(kind="label", pos=switch_stmt.pos, name=post_label,
                      text=f"{post_label}:")
    return Stmt(kind="block", pos=switch_stmt.pos, body=[result, label_stmt] if result else [label_stmt])


def _compile_cfg(statements: Sequence[Stmt]) -> Tuple[_CFG, List[str]]:
    cfg = _CFG()
    notes: List[str] = []

    def compile_stmt(stmt: Stmt, next_id: int) -> int:
        if stmt.kind == "empty":
            return next_id
        if stmt.kind == "block":
            return compile_block(stmt.body or [], next_id)
        if stmt.kind == "label":
            node = cfg.add("label", stmt)
            cfg.nodes[node]["succ"] = [(next_id, None)]
            cfg.labels[stmt.name] = node
            return node
        if stmt.kind == "goto":
            node = cfg.add("goto", stmt, target=stmt.name)
            cfg.gotos.append((node, stmt.name))
            return node
        if stmt.kind == "return":
            return cfg.add("return", stmt)
        if stmt.kind == "simple":
            node = cfg.add("simple", stmt)
            cfg.nodes[node]["succ"] = [(next_id, None)]
            return node
        if stmt.kind == "if":
            then_entry = compile_stmt(stmt.then_branch or Stmt("empty", stmt.pos), next_id)
            else_entry = compile_stmt(stmt.else_branch or Stmt("empty", stmt.pos), next_id)
            node = cfg.add("condition", stmt, cond=stmt.cond or [])
            cfg.nodes[node]["succ"] = [(then_entry, True), (else_entry, False)]
            return node
        if stmt.kind == "loop":
            node = cfg.add("condition", stmt, cond=stmt.cond or [], loop=True)
            body_entry = compile_stmt(stmt.then_branch or Stmt("empty", stmt.pos), node)
            cfg.nodes[node]["succ"] = [(body_entry, True), (next_id, False)]
            return node
        if stmt.kind == "switch":
            desugared = _desugar_switch(stmt)
            if desugared is not stmt:
                notes.append("switch_desugared_to_if_chain")
                return compile_stmt(desugared, next_id)
            notes.append("switch_abstraction")
            body_entry = compile_stmt(stmt.then_branch or Stmt("empty", stmt.pos), next_id)
            node = cfg.add("condition", stmt, cond=stmt.cond or [], switch=True)
            cfg.nodes[node]["succ"] = [(body_entry, None), (next_id, None)]
            return node
        node = cfg.add("simple", stmt)
        cfg.nodes[node]["succ"] = [(next_id, None)]
        return node

    def compile_block(items: Sequence[Stmt], next_id: int) -> int:
        entry = next_id
        for stmt in reversed(list(items)):
            entry = compile_stmt(stmt, entry)
        return entry

    exit_id = cfg.add("exit", pos=10**12)
    cfg.entry = compile_block(statements, exit_id)
    for node, label in cfg.gotos:
        target = cfg.labels.get(label)
        if target:
            cfg.nodes[node]["succ"] = [(target, None)]
        else:
            notes.append(f"unresolved_goto:{label}")
    return cfg, notes


def _find_function_tokens(tokens: Sequence[Token], function_name: str, sink_aliases: Set[str],
                          expected_caller: str = "") -> Tuple[List[Token], str]:
    """Locate the function body tokens for *function_name* in a decompile source.

    When *expected_caller* is provided, function definitions whose decompiler
    header lists the expected caller receive a scoring bonus.  This helps
    disambiguate identically-named static / inline variants in large firmware
    binaries.
    """
    candidates: List[Tuple[int, int, int, str, int]] = []
    for i, token in enumerate(tokens):
        if not _IDENT_RE.match(token.value):
            continue
        if i + 1 >= len(tokens) or tokens[i + 1].value != "(":
            continue
        close = _match_balanced(tokens, i + 1, "(", ")")
        if close < 0 or close + 1 >= len(tokens) or tokens[close + 1].value != "{":
            continue
        end = _match_balanced(tokens, close + 1, "{", "}")
        if end < 0:
            continue
        body = tokens[close + 2:end]
        score = 0
        if token.value == function_name:
            score += 100
        body_names = {item.value for item in body}
        if body_names & sink_aliases:
            score += 10
        # Bonus: caller listed in the decompiler header comment
        if expected_caller and score >= 100:
            header_end = i
            header_text = _token_text(tokens[max(0, i - 500):i])
            if re.search(rf'\b{re.escape(expected_caller)}\b', header_text):
                score += 5
        candidates.append((score, close + 2, end, token.value, token.pos))
    candidates.sort(key=lambda item: (-item[0], item[4]))
    if not candidates or candidates[0][0] <= 0:
        return [], function_name
    _, start, end, name, _ = candidates[0]
    return list(tokens[start:end]), name


def _walk_statements(statements: Sequence[Stmt]) -> Iterable[Stmt]:
    for stmt in statements:
        yield stmt
        if stmt.body:
            yield from _walk_statements(stmt.body)
        for child in (stmt.then_branch, stmt.else_branch):
            if child:
                yield from _walk_statements([child])


def _split_call_args(tokens: Sequence[Token]) -> List[List[Token]]:
    args: List[List[Token]] = [[]]
    depth = 0
    for token in tokens:
        if token.value in {"(", "["}:
            depth += 1
        elif token.value in {")", "]"}:
            depth = max(0, depth - 1)
        if token.value == "," and depth == 0:
            args.append([])
        else:
            args[-1].append(token)
    return [arg for arg in args if arg]


def _calls_in_tokens(tokens: Sequence[Token]) -> List[Dict[str, Any]]:
    calls: List[Dict[str, Any]] = []
    i = 0
    while i + 1 < len(tokens):
        callee = tokens[i].value
        if _IDENT_RE.match(callee) and callee not in _CONTROL_CALLEES and tokens[i + 1].value == "(":
            close = _match_balanced(tokens, i + 1, "(", ")")
            if close > i:
                calls.append(
                    {
                        "callee": callee,
                        "pos": tokens[i].pos,
                        "args": _split_call_args(tokens[i + 2:close]),
                    }
                )
                i = close + 1
                continue
        i += 1
    return calls


def _statement_tokens(text: str) -> List[Token]:
    return _tokens(text)


def _collect_aliases(statements: Sequence[Stmt]) -> List[Dict[str, Any]]:
    aliases: List[Dict[str, Any]] = []
    for stmt in _walk_statements(statements):
        if stmt.kind != "simple":
            continue
        tokens = _statement_tokens(stmt.text)
        for index, token in enumerate(tokens):
            if token.value != "=":
                continue
            if index == 0 or tokens[index - 1].value in {"=", "!", "<", ">"}:
                continue
            name = tokens[index - 1].value
            if not _IDENT_RE.match(name):
                continue
            calls = _calls_in_tokens(tokens[index + 1:])
            if calls:
                aliases.append(
                    {
                        "pos": stmt.pos,
                        "variable": name,
                        "callee": calls[0]["callee"],
                        "args": calls[0]["args"],
                    }
                )
    return sorted(aliases, key=lambda item: int(item["pos"]))


def _alias_for(variable: str, pos: int, aliases: Sequence[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
    chosen = None
    for item in aliases:
        if item.get("variable") == variable and int(item.get("pos") or 0) <= pos:
            chosen = item
    return chosen


def _strip_outer_parens(tokens: Sequence[Token]) -> List[Token]:
    result = list(tokens)
    changed = True
    while changed and len(result) >= 2 and result[0].value == "(" and result[-1].value == ")":
        changed = False
        close = _match_balanced(result, 0, "(", ")")
        if close == len(result) - 1:
            result = result[1:-1]
            changed = True
    return result


def _split_top_level(tokens: Sequence[Token], operator: str) -> Optional[List[List[Token]]]:
    parts: List[List[Token]] = [[]]
    depth = 0
    found = False
    for token in tokens:
        if token.value in {"(", "["}:
            depth += 1
        elif token.value in {")", "]"}:
            depth = max(0, depth - 1)
        if token.value == operator and depth == 0:
            found = True
            parts.append([])
        else:
            parts[-1].append(token)
    return parts if found else None


def _last_comma_operand(tokens: Sequence[Token]) -> List[Token]:
    parts = _split_top_level(tokens, ",")
    if parts:
        return parts[-1]
    return list(tokens)


def _literal_strings(tokens: Sequence[Token]) -> List[str]:
    values = []
    for token in tokens:
        if len(token.value) >= 2 and token.value[0] in {"'", '"'}:
            values.append(token.value[1:-1])
    return values


def _normalise_callee(name: str) -> str:
    lowered = name.strip().lower()
    lowered = lowered.removeprefix("sink_hook_").removeprefix("wrapped_")
    return lowered


def _call_result_atom(callee: str, suffix: str) -> str:
    return f"call_result:{_normalise_callee(callee)}:{suffix}"


def _condition_atom(tokens: Sequence[Token], aliases: Sequence[Mapping[str, Any]], pos: int) -> Tuple[str, bool]:
    tokens = _strip_outer_parens(_last_comma_operand(tokens))
    if not tokens:
        return "branch:empty", True
    if tokens[0].value == "!":
        atom, polarity = _condition_atom(tokens[1:], aliases, pos)
        return atom, not polarity

    for op in ("==", "!=", ">=", "<=", ">", "<"):
        parts = _split_top_level(tokens, op)
        if not parts or len(parts) != 2:
            continue
        left, right = _strip_outer_parens(parts[0]), _strip_outer_parens(parts[1])
        left_calls = _calls_in_tokens(left)
        right_calls = _calls_in_tokens(right)
        zero_right = _token_text(right).strip() in {"0", "NULL", "nullptr"}
        zero_left = _token_text(left).strip() in {"0", "NULL", "nullptr"}
        call = left_calls[0] if left_calls else (right_calls[0] if right_calls else None)
        if call and _normalise_callee(call["callee"]) in {"strcmp", "strcasecmp", "strncmp", "strncasecmp"}:
            strings = _literal_strings(left + right)
            literal = _sanitize(strings[-1] if strings else "string")
            atom = f"string_compare:{literal}:equal"
            if op == "==" and (zero_left or zero_right):
                return atom, True
            if op == "!=" and (zero_left or zero_right):
                return atom, False
        for side, other, swap in ((left, right, False), (right, left, True)):
            if len(side) == 1 and _IDENT_RE.match(side[0].value):
                alias = _alias_for(side[0].value, pos, aliases)
                other_text = _token_text(other).strip()
                if alias and other_text in {"0", "NULL", "nullptr"}:
                    callee = str(alias.get("callee") or "")
                    effective_op = {">": "<", ">=": "<=", "<": ">", "<=": ">="}.get(op, op) if swap else op
                    if effective_op in {">=", ">"}:
                        return _call_result_atom(callee, "nonnegative"), True
                    if effective_op in {"<", "<="}:
                        return _call_result_atom(callee, "nonnegative"), False
                    if effective_op == "!=":
                        return _call_result_atom(callee, "truthy"), True
                    if effective_op == "==":
                        return _call_result_atom(callee, "truthy"), False
        break

    calls = _calls_in_tokens(tokens)
    if calls:
        call = calls[0]
        callee = _normalise_callee(str(call.get("callee") or ""))
        if callee in {"strcmp", "strcasecmp", "strncmp", "strncasecmp"}:
            strings = _literal_strings(tokens)
            literal = _sanitize(strings[-1] if strings else "string")
            return f"string_compare:{literal}:equal", False
        return _call_result_atom(callee, "truthy"), True

    if len(tokens) == 1 and _IDENT_RE.match(tokens[0].value):
        alias = _alias_for(tokens[0].value, pos, aliases)
        if alias:
            return _call_result_atom(str(alias.get("callee") or ""), "truthy"), True

    digest = hashlib.sha1(_token_text(tokens).encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"branch:{digest}", True


DNF = Set[frozenset[str]]


def _literal(atom: str, polarity: bool) -> str:
    return atom if polarity else "!" + atom


def _neg(literal: str) -> str:
    return literal[1:] if literal.startswith("!") else "!" + literal


def _add_literal(clause: frozenset[str], literal: str) -> Optional[frozenset[str]]:
    if _neg(literal) in clause:
        return None
    return frozenset(set(clause) | {literal})


def _simplify_dnf(dnf: DNF, limit: int = 256) -> DNF:
    clean = {clause for clause in dnf if not any(_neg(lit) in clause for lit in clause)}
    absorbed: Set[frozenset[str]] = set()
    for clause in sorted(clean, key=lambda item: (len(item), sorted(item))):
        if any(existing.issubset(clause) for existing in absorbed):
            continue
        absorbed.add(clause)
        if len(absorbed) >= limit:
            break
    return absorbed


def _and_dnf(left: DNF, right: DNF) -> DNF:
    combined: DNF = set()
    for l_clause in left:
        for r_clause in right:
            clause: Optional[frozenset[str]] = l_clause
            for lit in r_clause:
                if clause is None:
                    break
                clause = _add_literal(clause, lit)
            if clause is not None:
                combined.add(clause)
    return _simplify_dnf(combined)


def _or_dnf(left: DNF, right: DNF) -> DNF:
    return _simplify_dnf(set(left) | set(right))


def _condition_dnf(tokens: Sequence[Token], aliases: Sequence[Mapping[str, Any]], pos: int, desired: bool) -> DNF:
    tokens = _strip_outer_parens(_last_comma_operand(tokens))
    if not tokens:
        return {frozenset()} if desired else set()
    if tokens[0].value == "!":
        return _condition_dnf(tokens[1:], aliases, pos, not desired)
    parts = _split_top_level(tokens, "||")
    if parts:
        if desired:
            result: DNF = set()
            for part in parts:
                result = _or_dnf(result, _condition_dnf(part, aliases, pos, True))
            return result
        result = {frozenset()}
        for part in parts:
            result = _and_dnf(result, _condition_dnf(part, aliases, pos, False))
        return result
    parts = _split_top_level(tokens, "&&")
    if parts:
        if desired:
            result = {frozenset()}
            for part in parts:
                result = _and_dnf(result, _condition_dnf(part, aliases, pos, True))
            return result
        result = set()
        for part in parts:
            result = _or_dnf(result, _condition_dnf(part, aliases, pos, False))
        return result
    atom, polarity = _condition_atom(tokens, aliases, pos)
    return {frozenset({_literal(atom, polarity if desired else not polarity)})}


def _critical_atom(atom: str, critical_functions: AbstractSet[str]) -> bool:
    """Decide whether an atom encodes a semantically meaningful gate.

    Critical atoms are preserved during DNF collapse; non-critical atoms are
    replaced by a single ``prefix_reachable`` sentinel. The set of critical
    function names is derived from the contract's semantic_obligations,
    call_path, and input_dependency_hypothesis so that auth, parse, dispatch,
    and sink-wrapper calls are never collapsed away.
    """
    name = atom[1:] if atom.startswith("!") else atom
    if name.startswith("string_compare:"):
        return True
    if name.startswith("call_result:"):
        if not critical_functions:
            return True
        for func in critical_functions:
            if func and func in name:
                return True
        return False
    return False


def _collapse_prefix(dnf: DNF, critical_functions: AbstractSet[str]) -> DNF:
    collapsed: DNF = set()
    for clause in dnf:
        kept = {lit for lit in clause if _critical_atom(lit, critical_functions)}
        if len(kept) != len(clause):
            kept.add("prefix_reachable")
        collapsed.add(frozenset(kept))
    return _simplify_dnf(collapsed)


def _dnf_vars(dnf: DNF) -> List[str]:
    names = []
    for clause in dnf:
        for lit in clause:
            name = lit[1:] if lit.startswith("!") else lit
            if name not in names:
                names.append(name)
    return sorted(names)


def _dnf_to_expr(dnf: DNF) -> Any:
    dnf = _simplify_dnf(dnf)
    if not dnf:
        return False
    if frozenset() in dnf:
        return True

    def lit_expr(lit: str) -> Any:
        if lit.startswith("!"):
            return {"op": "not", "arg": {"op": "var", "name": lit[1:], "sort": "bool"}, "sort": "bool"}
        return {"op": "var", "name": lit, "sort": "bool"}

    clauses = []
    for clause in sorted(dnf, key=lambda item: (len(item), sorted(item))):
        args = [lit_expr(lit) for lit in sorted(clause)]
        clauses.append(args[0] if len(args) == 1 else {"op": "and", "args": args, "sort": "bool"})
    return clauses[0] if len(clauses) == 1 else {"op": "or", "args": clauses, "sort": "bool"}


def _sink_aliases(sink_name: str, sink_obj: Mapping[str, Any]) -> Set[str]:
    aliases = {_normalise_callee(sink_name), sink_name, f"sink_hook_{sink_name}", f"wrapped_{sink_name}"}
    for key in ("wrapped_sink", "name", "function"):
        value = str(sink_obj.get(key) or "").strip()
        if value:
            aliases.add(value)
            aliases.add(_normalise_callee(value))
            aliases.add(f"sink_hook_{value}")
    return {alias for alias in aliases if alias}


def _derive_critical_functions(contract: Mapping[str, Any]) -> AbstractSet[str]:
    """Derive the set of semantically-critical function names from contract context.

    These names are used by ``_critical_atom`` to decide which ``call_result:``
    atoms to preserve during DNF collapse. Sources (in priority order):

    1. ``semantic_obligations`` — every function with a ``preserve`` obligation
    2. ``call_path`` — every function on the source-to-sink path
    3. ``input_dependency_hypothesis.evidence`` — function names extracted from
       the human-readable evidence text
    """
    critical: Set[str] = set()

    obligations = contract.get("semantic_obligations") or []
    if isinstance(obligations, list):
        for item in obligations:
            if isinstance(item, dict) and str(item.get("obligation") or "").lower() == "preserve":
                name = str(item.get("function") or "").strip()
                if name:
                    critical.add(name)
                    critical.add(_normalise_callee(name))

    call_path = contract.get("call_path") or []
    if isinstance(call_path, list):
        for item in call_path:
            name = str(item if isinstance(item, str) else (item.get("function") or item.get("name") or "")).strip()
            if name:
                critical.add(name)
                critical.add(_normalise_callee(name))

    hypothesis = contract.get("input_dependency_hypothesis")
    if isinstance(hypothesis, dict):
        for field in ("evidence", "summary"):
            text = str(hypothesis.get(field) or "")
            for match in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
                if match not in {"if", "while", "for", "switch", "return", "sizeof"}:
                    critical.add(match)
                    critical.add(_normalise_callee(match))

    return frozenset(critical)


def _normalise_sink_call(callee: str, sink_name: str, aliases: Set[str]) -> Optional[str]:
    if callee in aliases or _normalise_callee(callee) in aliases:
        return sink_name
    normal = _normalise_callee(callee)
    if normal == _normalise_callee(sink_name):
        return sink_name
    return None


def _event_calls(cfg: _CFG, sink_name: str, aliases: Set[str]) -> Dict[int, List[Dict[str, Any]]]:
    events: Dict[int, List[Dict[str, Any]]] = {}
    for node_id, node in cfg.nodes.items():
        kind = str(node.get("kind") or "")
        if kind not in {"simple", "return"}:
            continue
        calls = _calls_in_tokens(_statement_tokens(str(node.get("text") or "")))
        for call in calls:
            identity = _normalise_sink_call(str(call.get("callee") or ""), sink_name, aliases)
            if not identity:
                continue
            args = call.get("args") or []
            events.setdefault(node_id, []).append(
                {
                    "identity": identity,
                    "callee": call.get("callee"),
                    "arg_count": len(args),
                    "raw_args": [_token_text(arg) for arg in args],
                    "pos": call.get("pos"),
                }
            )
    return events


def _propagate_event_conditions(
    cfg: _CFG,
    events: Mapping[int, List[Mapping[str, Any]]],
    aliases: Sequence[Mapping[str, Any]],
    critical_functions: AbstractSet[str] = frozenset(),
) -> Tuple[List[Dict[str, Any]], List[str]]:
    incoming: Dict[int, DNF] = {cfg.entry: {frozenset()}}
    worklist = [cfg.entry]
    notes: List[str] = []
    iterations = 0
    while worklist and iterations < 10000:
        iterations += 1
        node_id = worklist.pop(0)
        clauses = incoming.get(node_id, set())
        node = cfg.nodes.get(node_id, {})
        for target, edge in node.get("succ") or []:
            if target not in cfg.nodes:
                continue
            if edge is None:
                edge_dnf = {frozenset()}
            else:
                edge_dnf = _condition_dnf(node.get("cond") or [], aliases, int(node.get("pos") or 0), bool(edge))
            propagated = _and_dnf(clauses, edge_dnf)
            propagated = _simplify_dnf(propagated)
            old = incoming.get(target, set())
            new = _simplify_dnf(old | propagated)
            if new != old:
                incoming[target] = new
                worklist.append(target)
    if iterations >= 10000:
        notes.append("cfg_propagation_limit")
    event_conditions: List[Dict[str, Any]] = []
    for node_id, node_events in events.items():
        node = cfg.nodes.get(node_id, {})
        collapsed = _collapse_prefix(incoming.get(node_id, set()), critical_functions)
        for event in node_events:
            event_conditions.append({"event": dict(event), "dnf": collapsed, "order": int(node.get("pos") or 0)})
    return sorted(event_conditions, key=lambda item: item["order"]), notes


def _binary_sha256(path: Any) -> str:
    try:
        candidate = Path(str(path or "")).expanduser()
        if candidate.exists() and candidate.is_file():
            return hashlib.sha256(candidate.read_bytes()).hexdigest()
    except OSError:
        pass
    return ""


def _source_digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return stable_digest(str(path))


def _artifact_ref(path: Path, artifact: Mapping[str, Any], *, role: str, contract_id: str) -> Dict[str, Any]:
    return {
        "role": role,
        "contract_id": contract_id,
        "path_id": str(artifact.get("path_id") or ""),
        "function": str((artifact.get("function") or {}).get("name") or ""),
        "artifact_path": str(path),
        "digest": str((artifact.get("artifact_digests") or {}).get("contract") or ""),
        "status": "generated" if not artifact.get("uncertainties") else "unknown",
    }


def _artifact_summary(ref: Mapping[str, Any], artifact: Mapping[str, Any]) -> Dict[str, Any]:
    event = next(iter(artifact.get("sink_events") or []), {})
    return {
        "path_id": ref.get("path_id"),
        "function": ref.get("function"),
        "role": ref.get("role"),
        "artifact_path": ref.get("artifact_path"),
        "digest": ref.get("digest"),
        "status": ref.get("status"),
        "sink": event.get("identity"),
        "symbolic_inputs": [item.get("name") for item in artifact.get("symbolic_inputs") or [] if isinstance(item, dict)],
        "uncertainties": list(artifact.get("uncertainties") or []),
    }


def _placeholder_artifact(
    *,
    contract: Mapping[str, Any],
    function_name: str,
    function_address: str,
    path_id: str,
    reason: str,
    role: str,
    source_path: Optional[Path] = None,
) -> Dict[str, Any]:
    binary_evidence = contract.get("binary_evidence") if isinstance(contract.get("binary_evidence"), Mapping) else {}
    function = {
        "name": function_name or "unknown",
        "address": function_address or "",
        "architecture": "mips32",
        "pointer_width": 32,
        "binary_sha256": _binary_sha256(binary_evidence.get("binary")),
    }
    return build_symbolic_path_contract(
        function,
        path_id,
        bounds=DEFAULT_SPSC_BOUNDS,
        symbolic_inputs=[],
        path_condition=[False],
        sink_events=[],
        safety_assertions=[True],
        uncertainties=[{"code": "unsupported_semantics", "reason": reason}],
        evidence={
            "extractor": "firmfuzz_lightweight_spsc",
            "extractor_version": EXTRACTOR_VERSION,
            "role": role,
            "contract_id": str(contract.get("contract_id") or ""),
            "source": str(source_path or ""),
            "reason": reason,
        },
    )


def extract_spsc_from_source(
    *,
    contract: Mapping[str, Any],
    source_path: Path,
    function_name: str,
    function_address: str,
    sink_name: str,
    role: str,
    path_id: Optional[str] = None,
    artifact_path: Optional[Path] = None,
    binary_sha256: str = "",
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    contract_id = str(contract.get("contract_id") or "")
    path_id = path_id or stable_path_id(function_address or function_name, contract.get("required_call_edges") or [], contract_id)
    sink_obj = contract.get("sink") if isinstance(contract.get("sink"), Mapping) else {}
    aliases = _sink_aliases(sink_name, sink_obj)
    source_path = Path(source_path)
    if not source_path.exists() or not source_path.is_file():
        artifact = _placeholder_artifact(
            contract=contract,
            function_name=function_name,
            function_address=function_address,
            path_id=path_id,
            reason="source_file_missing",
            role=role,
            source_path=source_path,
        )
        if artifact_path:
            write_symbolic_path_contract(artifact, artifact_path)
        ref = _artifact_ref(Path(artifact_path or source_path), artifact, role=role, contract_id=contract_id)
        return artifact, ref, _artifact_summary(ref, artifact)

    text = source_path.read_text(encoding="utf-8", errors="replace")
    all_tokens = _tokens(text)
    expected_caller, _ = _edge_caller(contract)
    body_tokens, actual_function = _find_function_tokens(
        all_tokens, function_name, aliases, expected_caller=expected_caller
    )
    if not body_tokens:
        artifact = _placeholder_artifact(
            contract=contract,
            function_name=function_name,
            function_address=function_address,
            path_id=path_id,
            reason="function_body_not_found",
            role=role,
            source_path=source_path,
        )
        if artifact_path:
            write_symbolic_path_contract(artifact, artifact_path)
        ref = _artifact_ref(Path(artifact_path or source_path), artifact, role=role, contract_id=contract_id)
        return artifact, ref, _artifact_summary(ref, artifact)

    statements = _Parser(body_tokens).parse_block()
    aliases_found = _collect_aliases(statements)
    cfg, cfg_notes = _compile_cfg(statements)
    events = _event_calls(cfg, sink_name, aliases)
    critical_functions = _derive_critical_functions(contract)
    event_conditions, propagation_notes = _propagate_event_conditions(
        cfg, events, aliases_found, critical_functions
    )
    notes = list(dict.fromkeys(cfg_notes + propagation_notes))

    uncertainties = []
    if not event_conditions:
        uncertainties.append({"code": "unsupported_semantics", "reason": "sink_event_not_reached_by_cfg"})
    if any(note.startswith("unresolved_goto") for note in notes):
        uncertainties.append({"code": "unsupported_semantics", "reason": ",".join(notes)})

    symbolic_inputs: List[Dict[str, Any]] = []
    sink_events: List[Dict[str, Any]] = []
    seen_inputs: Set[str] = set()
    for order, item in enumerate(event_conditions):
        dnf = item.get("dnf") or set()
        for name in _dnf_vars(dnf):
            if name not in seen_inputs:
                seen_inputs.add(name)
                symbolic_inputs.append({"name": name, "sort": "bool", "values": [False, True]})
        event = item.get("event") or {}
        sink_events.append(
            {
                "kind": "sink",
                "identity": sink_name,
                "args": [f"arg{index}" for index in range(int(event.get("arg_count") or 0))],
                "condition": _dnf_to_expr(dnf),
                "order": order,
                "source_callee": event.get("callee"),
                "arg_count": int(event.get("arg_count") or 0),
            }
        )

    function = {
        "name": actual_function or function_name or "unknown",
        "address": function_address or "",
        "architecture": "mips32",
        "pointer_width": 32,
        "binary_sha256": binary_sha256 or _binary_sha256((contract.get("binary_evidence") or {}).get("binary")),
    }
    artifact = build_symbolic_path_contract(
        function,
        path_id,
        bounds=DEFAULT_SPSC_BOUNDS,
        symbolic_inputs=symbolic_inputs,
        path_condition=[True],
        sink_events=sink_events,
        safety_assertions=[True],
        uncertainties=uncertainties,
        evidence={
            "extractor": "firmfuzz_lightweight_spsc",
            "extractor_version": EXTRACTOR_VERSION,
            "role": role,
            "contract_id": contract_id,
            "source": str(source_path),
            "source_sha256": _source_digest(source_path),
            "function": actual_function,
            "requested_function": function_name,
            "sink": sink_name,
            "sink_aliases": sorted(aliases),
            "cfg_node_count": len(cfg.nodes),
            "sink_event_count": len(sink_events),
            "aliases": [
                {"variable": item.get("variable"), "callee": item.get("callee"), "pos": item.get("pos")}
                for item in aliases_found
            ],
            "event_reachability_dnf": [
                [sorted(list(clause)) for clause in sorted(item.get("dnf") or [], key=lambda clause: sorted(clause))]
                for item in event_conditions
            ],
            "raw_sink_calls": [item.get("event") for item in event_conditions],
            "notes": notes,
        },
    )
    if artifact_path:
        write_symbolic_path_contract(artifact, artifact_path)
    ref = _artifact_ref(Path(artifact_path or source_path), artifact, role=role, contract_id=contract_id)
    return artifact, ref, _artifact_summary(ref, artifact)


def _name_of(value: Any) -> str:
    if isinstance(value, Mapping):
        return str(value.get("name") or value.get("function") or "").strip()
    return str(value or "").strip()


def _edge_caller(contract: Mapping[str, Any]) -> Tuple[str, str]:
    edges = contract.get("required_call_edges") if isinstance(contract.get("required_call_edges"), list) else []
    for edge in reversed(edges):
        if not isinstance(edge, Mapping):
            continue
        caller = str(edge.get("caller") or edge.get("from") or edge.get("source") or "").strip()
        callee = str(edge.get("callee") or edge.get("to") or edge.get("target") or "").strip()
        sink = _name_of(contract.get("sink"))
        if caller and (callee == sink or _normalise_callee(callee) == _normalise_callee(sink)):
            return caller, str(edge.get("caller_addr") or edge.get("caller_address") or edge.get("addr") or "")
    path = [_name_of(item) for item in contract.get("call_path") or []]
    if len(path) >= 2:
        return path[-2], ""
    return path[0] if path else _name_of(contract.get("entry")), ""


def _path_node_address(contract: Mapping[str, Any], function_name: str) -> str:
    evidence = contract.get("binary_evidence") if isinstance(contract.get("binary_evidence"), Mapping) else {}
    for node in evidence.get("path_nodes") or []:
        if not isinstance(node, Mapping):
            continue
        if str(node.get("name") or "") == function_name:
            return str(node.get("addr") or node.get("address") or "")
    entry = evidence.get("entry") if isinstance(evidence.get("entry"), Mapping) else {}
    if str(entry.get("name") or "") == function_name:
        return str(entry.get("address") or "")
    return ""


def _decompile_source_for_contract(contract: Mapping[str, Any], ida_export_dir: Any) -> Tuple[Optional[Path], str, str]:
    function_name, edge_addr = _edge_caller(contract)
    address = edge_addr or _path_node_address(contract, function_name)
    decompile_dir = Path(str(ida_export_dir or "")).expanduser() / "decompile"
    if address:
        key = address.lower().removeprefix("0x")
        candidate = decompile_dir / f"{key.upper()}.c"
        if candidate.exists():
            return candidate, function_name, address
        candidate = decompile_dir / f"{key}.c"
        if candidate.exists():
            return candidate, function_name, address
    if decompile_dir.exists():
        for candidate in sorted(decompile_dir.glob("*.c")):
            try:
                text = candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if re.search(rf"\b{re.escape(function_name)}\s*\(", text):
                return candidate, function_name, address
    return None, function_name, address


def _selected_contract_ids(output: Mapping[str, Any]) -> Set[str]:
    selected = output.get("selected_contract") if isinstance(output.get("selected_contract"), Mapping) else {}
    ids = {str(selected.get("contract_id") or output.get("selected_contract_id") or "").strip()}
    return {item for item in ids if item}


def construct_original_spsc_artifacts(state: Dict[str, Any], *, output_base: Optional[Path] = None) -> Dict[str, Any]:
    output_base = Path(output_base or state.get("output_dir") or ".").expanduser()
    ida_export_dir = state.get("ida_export_dir") or state.get("export_dir") or ""
    root = output_base / "phase_02" / "spsc"
    generated = 0
    unknown = 0
    summaries: List[Dict[str, Any]] = []
    for contract in state.get("semantic_contracts") or []:
        if not isinstance(contract, dict):
            continue
        contract_id = str(contract.get("contract_id") or "")
        source_path, function_name, address = _decompile_source_for_contract(contract, ida_export_dir)
        path_id = stable_path_id(address or function_name, contract.get("required_call_edges") or [], contract_id)
        artifact_path = root / contract_id / f"{path_id}.original.spsc.json"
        if source_path is None:
            artifact = _placeholder_artifact(
                contract=contract,
                function_name=function_name,
                function_address=address,
                path_id=path_id,
                reason="original_decompile_source_missing",
                role="original",
            )
            write_symbolic_path_contract(artifact, artifact_path)
            ref = _artifact_ref(artifact_path, artifact, role="original", contract_id=contract_id)
            summary = _artifact_summary(ref, artifact)
        else:
            artifact, ref, summary = extract_spsc_from_source(
                contract=contract,
                source_path=source_path,
                function_name=function_name,
                function_address=address,
                sink_name=_name_of(contract.get("sink")),
                role="original",
                path_id=path_id,
                artifact_path=artifact_path,
            )
        existing_refs = [item for item in contract.get("symbolic_path_contract_refs") or [] if not (isinstance(item, Mapping) and item.get("role") == "original")]
        existing_refs.append(ref)
        contract["symbolic_path_contract_refs"] = existing_refs
        contract["symbolic_path_contract_summaries"] = [
            item for item in contract.get("symbolic_path_contract_summaries") or []
            if not (isinstance(item, Mapping) and item.get("role") == "original")
        ] + [summary]
        _sync_obligation(contract, path_id, function_name, ref.get("status"))
        summaries.append({"contract_id": contract_id, **summary})
        if ref.get("status") == "generated":
            generated += 1
        else:
            unknown += 1
    result = {
        "version": 1,
        "role": "original",
        "artifact_root": str(root),
        "generated": generated,
        "unknown": unknown,
        "total": generated + unknown,
        "contracts": summaries,
    }
    state["original_spsc_summary"] = result
    return result


def _sync_obligation(contract: Dict[str, Any], path_id: str, function_name: str, status: Any) -> None:
    obligations = contract.setdefault("symbolic_path_obligations", [])
    matched = False
    for obligation in obligations:
        if not isinstance(obligation, dict):
            continue
        if str(obligation.get("function") or "") == function_name:
            obligation["path_id"] = path_id
            obligation["status"] = "generated" if status == "generated" else "not_generated"
            obligation["required"] = True
            matched = True
    if not matched:
        obligations.append(
            {
                "function": function_name,
                "path_id": path_id,
                "status": "generated" if status == "generated" else "not_generated",
                "required": True,
            }
        )


def _source_files(output: Mapping[str, Any]) -> List[Path]:
    result: List[Path] = []
    for item in output.get("source_files") or []:
        raw = item.get("path") if isinstance(item, Mapping) else item
        if not raw:
            continue
        path = Path(str(raw)).expanduser()
        if path.exists() and path.is_file():
            result.append(path)
    return result


def construct_reconstructed_spsc_artifacts(
    state: Dict[str, Any],
    output: Dict[str, Any],
    *,
    output_base: Optional[Path] = None,
) -> Dict[str, Any]:
    output_base = Path(output_base or state.get("output_dir") or ".").expanduser()
    root = output_base / "phase_03" / "spsc"
    selected_ids = _selected_contract_ids(output)
    source_files = _source_files(output)
    contracts = [
        contract for contract in state.get("semantic_contracts") or []
        if isinstance(contract, dict) and (not selected_ids or str(contract.get("contract_id") or "") in selected_ids)
    ]
    pairs: List[Dict[str, Any]] = []
    summaries: List[Dict[str, Any]] = []
    generated = 0
    unknown = 0
    for contract in contracts:
        contract_id = str(contract.get("contract_id") or "")
        refs = [item for item in contract.get("symbolic_path_contract_refs") or [] if isinstance(item, Mapping) and item.get("role") == "original"]
        if not refs:
            continue
        function_name, address = _edge_caller(contract)
        address = address or _path_node_address(contract, function_name)
        sink_name = _name_of(contract.get("sink"))
        for ref in refs:
            path_id = str(ref.get("path_id") or stable_path_id(address or function_name, contract.get("required_call_edges") or [], contract_id))
            artifact_path = root / contract_id / f"{path_id}.reconstructed.spsc.json"
            chosen_source = _choose_reconstructed_source(source_files, function_name, sink_name)
            if chosen_source is None:
                artifact = _placeholder_artifact(
                    contract=contract,
                    function_name=function_name,
                    function_address=address,
                    path_id=path_id,
                    reason="reconstructed_source_missing",
                    role="reconstructed",
                )
                write_symbolic_path_contract(artifact, artifact_path)
                rref = _artifact_ref(artifact_path, artifact, role="reconstructed", contract_id=contract_id)
                summary = _artifact_summary(rref, artifact)
            else:
                artifact, rref, summary = extract_spsc_from_source(
                    contract=contract,
                    source_path=chosen_source,
                    function_name=function_name,
                    function_address=address,
                    sink_name=sink_name,
                    role="reconstructed",
                    path_id=path_id,
                    artifact_path=artifact_path,
                )
            pairs.append(
                {
                    "contract_id": contract_id,
                    "path_id": path_id,
                    "original_contract": ref.get("artifact_path"),
                    "reconstructed_contract": rref.get("artifact_path"),
                    "preservation_only": False,
                }
            )
            summaries.append({"contract_id": contract_id, **summary})
            if rref.get("status") == "generated":
                generated += 1
            else:
                unknown += 1
    if pairs:
        output["symbolic_contract_pairs"] = pairs
    output["reconstructed_symbolic_path_contract_summaries"] = summaries
    output["spsc_reconstruction_summary"] = {
        "version": 1,
        "role": "reconstructed",
        "artifact_root": str(root),
        "generated": generated,
        "unknown": unknown,
        "total": generated + unknown,
        "contracts": summaries,
    }
    return output["spsc_reconstruction_summary"]


def _choose_reconstructed_source(source_files: Sequence[Path], function_name: str, sink_name: str) -> Optional[Path]:
    if not source_files:
        return None
    sink_pattern = re.compile(rf"\b(?:sink_hook_)?{re.escape(sink_name)}\s*\(")
    function_pattern = re.compile(rf"\b{re.escape(function_name)}\s*\(")
    scored: List[Tuple[int, Path]] = []
    for path in source_files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        score = 0
        if function_pattern.search(text):
            score += 10
        if sink_pattern.search(text):
            score += 100
        if score:
            scored.append((score, path))
    if not scored:
        return source_files[0]
    scored.sort(key=lambda item: (-item[0], str(item[1])))
    return scored[0][1]


def persist_symbolic_counterexamples(output: Dict[str, Any], *, output_base: Optional[Path] = None) -> List[str]:
    gate = output.get("symbolic_equivalence_gate") if isinstance(output.get("symbolic_equivalence_gate"), Mapping) else {}
    results = gate.get("results") if isinstance(gate.get("results"), list) else output.get("symbolic_equivalence_results")
    if not isinstance(results, list):
        return []
    output_base = Path(output_base or ".").expanduser()
    root = output_base / "phase_03" / "spsc" / "counterexamples"
    paths: List[str] = []
    for result in results:
        if not isinstance(result, Mapping) or not result.get("counterexample"):
            continue
        cid = str(result.get("contract_id") or "contract")
        pid = str(result.get("path_id") or "path")
        path = root / _sanitize(cid) / f"{_sanitize(pid)}.counterexample.json"
        paths.append(write_counterexample(result, path))
    if paths:
        output["symbolic_counterexample_artifacts"] = paths
    return paths
