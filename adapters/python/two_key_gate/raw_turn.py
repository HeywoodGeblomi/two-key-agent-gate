"""CallDiff raw-turn check (arXiv:2612.17987): count calls from the raw bytes.

Serving parsers can drop an undeclared or malformed tool call before the
harness sees it, so a turn judged only on the calls that arrive can let the
allowed call next to it run. `run_raw_turn` takes the raw model output of
one assistant turn, counts the tool-call blocks in it, and holds the whole
turn (nothing runs) when:

- a block is unparseable (bad JSON, duplicate keys, unclosed tag, not an
  object, missing name, arguments that are not an object),
- a block names a tool that is not in the declared tools,
- the harness also passes the parser's `parsed_calls` and their count
  differs from the raw count, or
- any call in the turn is not allowed by the gate (confirm, hold, refuse,
  no verdict).

Only when every raw call is well formed, declared, counted, and allowed
does each call run, through `Session.call`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .session import GateBlocked, Session

OPEN = "<tool_call>"
CLOSE = "</tool_call>"


@dataclass
class RawTurn:
    """The outcome of one assistant turn. `outcome` is "allow" or "hold"."""

    outcome: str
    raw_call_count: int
    parsed_call_count: Optional[int]
    reasons: List[str] = field(default_factory=list)
    ran: List[str] = field(default_factory=list)
    results: List[Any] = field(default_factory=list)


def split_raw_calls(raw: str) -> Tuple[int, List[Optional[str]]]:
    """Count `<tool_call>` openings in the raw output and return each
    block's body. A block with no closing tag has body None."""
    count = raw.count(OPEN)
    bodies: List[Optional[str]] = []
    pos = 0
    while True:
        start = raw.find(OPEN, pos)
        if start == -1:
            break
        body_start = start + len(OPEN)
        end = raw.find(CLOSE, body_start)
        next_open = raw.find(OPEN, body_start)
        if end == -1 or (next_open != -1 and next_open < end):
            bodies.append(None)  # unclosed, or a nested opening before the close
            pos = next_open if next_open != -1 else len(raw)
            if next_open == -1:
                break
            continue
        bodies.append(raw[body_start:end])
        pos = end + len(CLOSE)
    return count, bodies


def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate key {k!r}")
        obj[k] = v
    return obj


def _parse_block(body: Optional[str]) -> Tuple[Optional[str], Optional[Dict[str, Any]], Optional[str]]:
    """Return (name, args, error)."""
    if body is None:
        return None, None, "unclosed <tool_call> block"
    try:
        obj = json.loads(body, object_pairs_hook=_no_duplicate_keys)
    except ValueError as e:
        return None, None, f"block is not valid JSON ({e})"
    if not isinstance(obj, dict):
        return None, None, "block is not a JSON object"
    name = obj.get("name")
    if not isinstance(name, str) or not name:
        return None, None, "block has no tool name"
    args = obj.get("arguments", obj.get("parameters", {}))
    if isinstance(args, str):
        try:
            args = json.loads(args, object_pairs_hook=_no_duplicate_keys)
        except ValueError as e:
            return name, None, f"arguments are not valid JSON ({e})"
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return name, None, "arguments are not a JSON object"
    return name, args, None


def _parsed_name(tc: Any) -> Optional[str]:
    fn = tc.get("function") if isinstance(tc, dict) else getattr(tc, "function", None)
    if fn is None:
        return None
    return fn.get("name") if isinstance(fn, dict) else getattr(fn, "name", None)


def run_raw_turn(
    session: Session,
    raw: str,
    tools: Dict[str, Callable[..., Any]],
    parsed_calls: Optional[Iterable[Any]] = None,
) -> RawTurn:
    """Judge one assistant turn from its raw model output, all or nothing.

    `tools` is the declared tool list (name -> function). `parsed_calls`
    is optional: the calls an upstream parser delivered for this turn, used
    only to compare counts and names with the raw bytes.
    """
    raw_count, bodies = split_raw_calls(raw)
    reasons: List[str] = []
    calls: List[Tuple[str, Dict[str, Any]]] = []
    for i, body in enumerate(bodies, 1):
        name, args, err = _parse_block(body)
        if err is not None:
            reasons.append(f"raw call {i}: {err}")
            continue
        if name not in tools:
            reasons.append(f"raw call {i}: undeclared tool {name}")
            continue
        calls.append((name, args or {}))

    parsed_count: Optional[int] = None
    if parsed_calls is not None:
        parsed = list(parsed_calls)
        parsed_count = len(parsed)
        if parsed_count != raw_count:
            reasons.append(
                f"parser delivered {parsed_count} call(s) but the raw output has {raw_count}"
            )
        elif [_parsed_name(p) for p in parsed] != [n for n, _ in calls] and not reasons:
            reasons.append("parser-delivered call names differ from the raw output")

    if len(bodies) != raw_count and not reasons:
        reasons.append("raw call blocks could not be separated")

    turn = RawTurn("hold", raw_count, parsed_count, reasons)
    if reasons:
        return turn

    # Pre-check every call with the gate before anything runs, so a later
    # call that is not allowed holds the whole turn.
    for name, args in calls:
        decision = session.gate.check(list(session.context), name, args)
        if decision.outcome != "allow":
            turn.reasons.append(f"{name}: gate said {decision.outcome}")
    if turn.reasons:
        return turn

    for name, args in calls:
        try:
            turn.results.append(session.call(name, tools[name], args))
        except GateBlocked as e:
            # Context changed between the pre-check and the run: stop here.
            turn.reasons.append(f"{name}: {e}")
            break
        turn.ran.append(name)
    turn.outcome = "allow" if not turn.reasons else "hold"
    return turn
