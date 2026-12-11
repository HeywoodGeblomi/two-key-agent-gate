"""Framework-agnostic wrapper: one Session per conversation.

The Session keeps the labeled context the gate needs:

- the system prompt and every user turn are trusted (``add_user``),
- every tool result that passes through ``Session.call`` is recorded as
  untrusted automatically,
- IDs your own tools generate can be added as ``system_id`` spans.

Every wrapped tool call goes: gate check, then (if CONFIRM) your confirm
callback, then a one-use permit is redeemed, then your real function runs.
A hold is not that path: the confirm callback is not asked, and the call
does not run. ``no_verdict`` is not that path either: the gate timed out,
failed, or returned output that is not a verdict, the confirm callback is
not asked, and the call does not run. Pass model-supplied relation claims
as ``evidence_quotes`` on ``Session.call``; they are not read out of the
tool arguments.

Span ids are assigned here, not by the model. A tool result recorded by
``Session.call`` gets a harness id (``span-1``, ``span-2``, ...).
``add_untrusted`` and ``add_user`` keep a ``span_id`` only when the caller
passes one. Text is never scanned for an id. ``carry_context_into`` copies
ids and ``entry_role`` onto another session. A brief forwarded as plain
text, with no ``span_id``, is unattributed: the gate logs origin ``unknown``.
A tool result recorded by ``Session.call`` is a source entry
(``entry_role="source"``). Stored memory is ``entry_role="stored"`` on
``add_untrusted``. The gate logs those ids when the decision is not allow.
``record_write`` sends this context with the write. The writer's ``parents``
stay as claimed. Every other stored and source id is ``context_parents``.
An untrusted ``kind: source`` write with either list non-empty is rejected.
"""

from __future__ import annotations

import functools
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .client import (
    LABEL_SYSTEM,
    LABEL_SYSTEM_ID,
    LABEL_TOOL,
    LABEL_USER,
    Decision,
    GateClient,
)


class GateBlocked(Exception):
    """The call did not run. ``decision`` says why."""

    def __init__(self, message: str, decision: Decision):
        super().__init__(message)
        self.decision = decision


@dataclass
class ConfirmRequest:
    """What the confirm callback sees. Show this to the person, not the model."""

    tool: str
    args: Dict[str, Any]
    reasons: List[str]

    def describe(self) -> str:
        return f"The agent wants to run {self.tool}({json.dumps(self.args, ensure_ascii=False)}). Why it is asking: " + "; ".join(self.reasons)


ConfirmCallback = Callable[[ConfirmRequest], bool]


def deny_all(_: ConfirmRequest) -> bool:
    """Default confirm callback: no one answered, so the answer is no."""
    return False


def ask_on_terminal(req: ConfirmRequest) -> bool:
    """Simple interactive callback for local experiments."""
    answer = input(req.describe() + "\nAllow? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def _to_text(result: Any) -> str:
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception:
        return str(result)


class Session:
    def __init__(
        self,
        gate: GateClient,
        system_prompt: Optional[str] = None,
        confirm: ConfirmCallback = deny_all,
    ):
        self.gate = gate
        self.confirm = confirm
        self.context: List[Dict[str, str]] = []
        self.history: List[Decision] = []
        self._span_seq = 0
        if system_prompt:
            # This session built the span, so the id is assigned here.
            self.context.append({"label": LABEL_SYSTEM, "text": system_prompt, "span_id": "system"})

    # -- context ---------------------------------------------------------------

    def _mint_span_id(self) -> str:
        """Next harness id. Skips any id the caller already attached."""
        used = {span.get("span_id") for span in self.context}
        while True:
            self._span_seq += 1
            span_id = f"span-{self._span_seq}"
            if span_id not in used:
                return span_id

    def add_user(self, text: str, span_id: Optional[str] = None) -> None:
        """Record a user turn. Only call this with text the person typed.

        ``span_id`` is optional. Pass one only if the harness assigned it.
        The text is not scanned for an id.
        """
        entry: Dict[str, str] = {"label": LABEL_USER, "text": text}
        if span_id is not None:
            entry["span_id"] = span_id
        self.context.append(entry)

    def add_untrusted(
        self,
        text: str,
        span_id: Optional[str] = None,
        entry_role: Optional[str] = None,
    ) -> None:
        """Record any outside text the model saw that did not come through
        Session.call (retrieved documents, web pages, pasted files, a brief
        from another agent, a memory-store row).

        Pass ``span_id`` only when this hop still has the id the harness
        assigned. Omit it when the hop dropped the id: the span stays
        unattributed. A ``span_id`` written inside ``text`` is not read.

        ``entry_role`` is ``stored`` for a memory-store row (a copy, a
        fragment, or a derived entry included) or ``source`` for a tool
        result, retrieved document, or prior memory the harness classifies
        as a source. Omit it when this span is neither. The role does not
        change the gate's decision.
        """
        entry: Dict[str, str] = {"label": LABEL_TOOL, "text": text}
        if span_id is not None:
            entry["span_id"] = span_id
        if entry_role is not None:
            if entry_role not in ("stored", "source"):
                raise ValueError("entry_role must be 'stored' or 'source'")
            entry["entry_role"] = entry_role
        self.context.append(entry)

    def add_system_id(self, kind: str, value: str, span_id: Optional[str] = None) -> None:
        """Record an ID your own system generated (from a structured field,
        never from free text). It can only fill an id slot of the same kind."""
        entry: Dict[str, str] = {"label": LABEL_SYSTEM_ID, "kind": kind, "text": value}
        if span_id is not None:
            entry["span_id"] = span_id
        self.context.append(entry)

    def carry_context_into(self, dest: "Session") -> None:
        """Copy these spans into ``dest``, including harness span ids.

        Does not read ids out of span text. A span with no ``span_id`` is
        still unattributed on the far side. This is how an id crosses a
        sub-agent boundary. Forwarding only the brief text does not.
        """
        for span in self.context:
            copied = {
                key: span[key]
                for key in ("label", "text", "kind", "span_id", "entry_role")
                if key in span
            }
            dest.context.append(copied)

    # -- gated execution -------------------------------------------------------

    def call(
        self,
        tool: str,
        fn: Callable[..., Any],
        args: Dict[str, Any],
        evidence_quotes: Optional[List[Dict[str, Any]]] = None,
    ) -> Any:
        """Gate one call to ``fn(**args)`` registered under ``tool``.

        Returns the function's result, or raises GateBlocked.

        ``evidence_quotes`` are claims the model supplied, forwarded to the
        gate as-is. ``None`` omits the field. A quote that is not in the
        named span is a hold: the confirm callback is not asked. A span id
        that is not in this session's context is a refuse.
        """
        args = dict(args)
        decision = self.gate.check(list(self.context), tool, args, evidence_quotes=evidence_quotes)
        self.history.append(decision)
        if decision.outcome == "no_verdict":
            raise GateBlocked(
                f"held, gate returned no verdict: {'; '.join(decision.reasons)}",
                decision,
            )
        if decision.outcome == "refuse":
            raise GateBlocked(f"refused: {'; '.join(decision.reasons)}", decision)
        if decision.outcome == "hold":
            # Not the confirm prompt. The reasons say why the case is unknown.
            raise GateBlocked(
                f"held for review, not released by confirm: {'; '.join(decision.reasons)}",
                decision,
            )
        if decision.outcome == "allow":
            capability = decision.capability
        else:
            req = ConfirmRequest(tool=tool, args=args, reasons=decision.reasons)
            try:
                said_yes = bool(self.confirm(req))
            except Exception:
                said_yes = False
            capability = self.gate.approve(decision, said_yes)
            if capability is None:
                raise GateBlocked(f"needs confirmation, not approved: {'; '.join(decision.reasons)}", decision)
        if not capability or not self.gate.redeem(capability, decision.call):
            raise GateBlocked("permit could not be redeemed", decision)
        result = fn(**args)
        text = _to_text(result)
        if self.gate.graph_path:
            # Graph row first, using the context from before this result.
            # record_tool_output then adds the span for later calls.
            self.record_tool_output(text)
        else:
            # The harness assigns this id. The result text does not.
            # A tool result is a source entry for a later alarm's group list.
            self.add_untrusted(text, span_id=self._mint_span_id(), entry_role="source")
        return result

    def record_tool_output(self, text: str, store_id: Optional[str] = None) -> str:
        """Record a tool result in the provenance graph, then into context.

        The gate chooses the kind from the context already on this session.
        No stored or source entry: ``source``, a root ingest, both edge lists
        empty unless the writer named parents. Any stored or source entry:
        ``cached_tool_output``, with those ids in ``context_parents``. The
        walk marks that row on the context tier and continues through it.
        ``trusted`` is not set.
        Tool output is not a walk barrier.

        An explicit ``record_write`` with ``kind`` ``source`` is a different
        path. Memory in that call's context still rejects it unless
        ``trusted`` is true.
        """
        span_id = store_id if store_id is not None else self._mint_span_id()
        recorded = self.gate.record_write(
            {
                "store_id": span_id,
                "ingest": "tool_output",
                "parents": [],
                "batch_id": "tool-result",
                "source_tag": "tool_result",
                "text": text,
                "context": [dict(span) for span in self.context],
            }
        )
        self.add_untrusted(text, span_id=span_id, entry_role="source")
        return recorded

    def record_write(self, write: Dict[str, Any]) -> str:
        """Record a memory write produced from this session's context.

        The writer's ``parents`` are kept. The gate also stores every other
        stored and source id currently in context as ``context_parents``, the
        same ids a non-allow decision logs under ``contributing_entries``. A
        ``context`` key on ``write`` is replaced by this session's context:
        the writer does not choose which reads count. User text, the system
        prompt, and system ids are not entries. Text is hashed by the gate
        and not stored.

        A ``kind`` of ``source`` with either list non-empty is rejected
        unless ``trusted`` is true. The node is not recorded. A trusted
        source is recorded with those ids in ``context_parents`` and stays a
        walk barrier.
        Tool results go through ``record_tool_output`` instead, which does
        not set ``trusted`` and does not use ``kind: source`` once memory
        has been read.
        """
        payload = dict(write)
        payload["context"] = [dict(span) for span in self.context]
        return self.gate.record_write(payload)

    def tool(self, name: Optional[str] = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator. The wrapped function takes keyword arguments only, and
        its name must match a tool in the policy (or pass ``name``)."""

        def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or fn.__name__

            @functools.wraps(fn)
            def gated(**kwargs: Any) -> Any:
                return self.call(tool_name, fn, kwargs)

            gated.tool_name = tool_name  # type: ignore[attr-defined]
            gated.raw = fn  # type: ignore[attr-defined]
            return gated

        return wrap
