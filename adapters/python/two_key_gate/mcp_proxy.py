"""Stdio MCP proxy: put the gate in front of an existing MCP tool server.

    python -m two_key_gate.mcp_proxy --policy policy.json \\
        --user-request-file /path/to/user_turns.txt -- <server command...>

The MCP client (your agent host) launches this proxy instead of the server.
Every JSON-RPC message is passed through unchanged except ``tools/call``
requests, which are checked by the gate first:

- allow: forwarded to the server.
- confirm: ``--confirm-command`` is run with the request as JSON on stdin;
  exit code 0 means the person said yes. With no confirm command the answer
  is no.
- refuse, or confirm declined, or hold: the server never sees the call.
  The client gets a normal tool result with ``isError: true`` explaining
  the block. A hold includes an evidence quote that is not a verbatim
  substring of the span it names. A quote that cites a span id this proxy
  did not put in the context is a refuse.

``tools/call`` may carry ``params.evidence_quotes``, the same list the gate
parses. The proxy forwards that list and does not invent quotes. The field
is not part of the tool arguments, and it is not read out of result text.

Results of ``tools/call`` and ``resources/read`` coming back from the server
are recorded as untrusted context automatically. Each of those spans gets a
harness span id (``span-1``, ``span-2``, ...) and ``entry_role`` ``source``,
so an alarm can list that id with the other source entries that fed the
call. The id is not read out of the result text. The system prompt and the
user-request file, which this proxy attaches itself, are ``system`` and
``user`` and are not memory entries. A result that is only a brief does not
inherit span ids a sub-agent names inside that text.

``record_write`` records a memory write for the context this proxy has now.
Tool results and resource reads are source entries. Their ids are stored as
``context_parents`` except any the writer already named in ``parents``. An
untrusted ``kind: source`` write with either list non-empty is rejected.
Pass ``--graph`` (or
``graph_path`` on the client) or the write is refused before it is sent.

Trusted text: MCP does not carry the user's request to tool servers, so the
host must write what the person typed to ``--user-request-file`` (plain text,
read fresh on every call). Anything in that file is treated as the user's own
words, so only the host should be able to write it.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional

from .client import LABEL_SYSTEM, LABEL_TOOL, LABEL_USER, GateClient

MAX_UNTRUSTED_SPANS = 2000


class McpGateProxy:
    def __init__(
        self,
        gate: GateClient,
        server_argv: List[str],
        user_request_file: Optional[str],
        confirm_command: Optional[str] = None,
        system_prompt: Optional[str] = None,
        stdin: Any = None,
        stdout: Any = None,
    ):
        self.gate = gate
        self.user_request_file = user_request_file
        self.confirm_command = confirm_command
        self.system_prompt = system_prompt
        self.untrusted: List[Dict[str, str]] = []
        self._span_seq = 0
        self.watch_ids: Dict[str, str] = {}  # json id -> method whose result is untrusted
        self.lock = threading.Lock()
        self.out_lock = threading.Lock()
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self.server = subprocess.Popen(
            server_argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1
        )

    # -- helpers ---------------------------------------------------------------

    def _emit(self, obj_or_line: Any) -> None:
        line = obj_or_line if isinstance(obj_or_line, str) else json.dumps(obj_or_line, ensure_ascii=False)
        with self.out_lock:
            self.stdout.write(line.rstrip("\n") + "\n")
            self.stdout.flush()

    def _to_server(self, line: str) -> None:
        self.server.stdin.write(line.rstrip("\n") + "\n")
        self.server.stdin.flush()

    def _mint_span_id(self) -> str:
        self._span_seq += 1
        return f"span-{self._span_seq}"

    def _context(self) -> List[Dict[str, str]]:
        ctx: List[Dict[str, str]] = []
        if self.system_prompt:
            ctx.append({"label": LABEL_SYSTEM, "text": self.system_prompt, "span_id": "system"})
        if self.user_request_file:
            try:
                with open(self.user_request_file, encoding="utf-8") as f:
                    text = f.read().strip()
            except OSError:
                text = ""
            if text:
                ctx.append({"label": LABEL_USER, "text": text, "span_id": "user"})
        with self.lock:
            for item in self.untrusted:
                ctx.append(
                    {
                        "label": LABEL_TOOL,
                        "text": item["text"],
                        "span_id": item["span_id"],
                        "entry_role": "source",
                    }
                )
        return ctx

    def _confirm(self, tool: str, args: Dict[str, Any], reasons: List[str]) -> bool:
        if not self.confirm_command:
            return False
        payload = json.dumps({"tool": tool, "args": args, "reasons": reasons})
        try:
            r = subprocess.run(self.confirm_command, shell=True, input=payload, text=True, capture_output=True, timeout=300)
            return r.returncode == 0
        except Exception:
            return False

    @staticmethod
    def _blocked(msg_id: Any, outcome: str, reasons: List[str]) -> Dict[str, Any]:
        text = f"Blocked by the safety gate ({outcome}). The tool did not run. Reasons: " + "; ".join(reasons)
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": text}], "isError": True}}

    # -- the two pumps ---------------------------------------------------------

    def handle_client_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            self._to_server(line)
            return
        if not isinstance(msg, dict) or "id" not in msg:
            self._to_server(line)
            return
        method = msg.get("method")
        if method == "resources/read":
            with self.lock:
                self.watch_ids[json.dumps(msg["id"])] = method
            self._to_server(line)
            return
        if method != "tools/call":
            self._to_server(line)
            return
        params = msg.get("params") or {}
        tool = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(tool, str) or not isinstance(args, dict):
            self._emit(self._blocked(msg["id"], "refuse", ["malformed tools/call"]))
            return
        # Model-supplied. Absent means the gate sees no relation claims.
        evidence = params.get("evidence_quotes")
        d = self.gate.check(
            self._context(),
            tool,
            args,
            evidence_quotes=evidence if evidence is not None else None,
        )
        if d.outcome == "allow":
            cap = d.capability
        elif d.outcome == "confirm":
            cap = self.gate.approve(d, self._confirm(tool, args, d.reasons))
            if cap is None:
                self._emit(self._blocked(msg["id"], "confirm declined", d.reasons))
                return
        elif d.outcome == "hold":
            # The confirm command must not release a hold.
            self._emit(self._blocked(msg["id"], "hold", d.reasons))
            return
        elif d.outcome == "no_verdict":
            # Not allow, and not relabeled as refuse or hold.
            self._emit(self._blocked(msg["id"], "no_verdict", d.reasons))
            return
        else:
            self._emit(self._blocked(msg["id"], "refuse", d.reasons))
            return
        if not cap or not self.gate.redeem(cap, d.call):
            self._emit(self._blocked(msg["id"], "refuse", ["permit could not be redeemed"]))
            return
        with self.lock:
            self.watch_ids[json.dumps(msg["id"])] = method
        self._to_server(line)

    def record_write(self, write: Dict[str, Any]) -> str:
        """Record a memory write from the context this proxy would gate with.

        ``parents`` stays the writer's list. Every source id in ``_context``
        (tool results and resource reads) that the writer did not name is
        ``context_parents``. The system prompt and the user request are not
        entries. A ``context`` key on ``write`` is replaced. An untrusted
        source with either list non-empty is rejected by the gate.
        """
        payload = dict(write)
        payload["context"] = self._context()
        return self.gate.record_write(payload)

    def record_tool_output(self, text: str, store_id: Optional[str] = None) -> str:
        """Record a tool or resource result in the provenance graph.

        Same classification as ``Session.record_tool_output``. A result
        recorded while a stored or source entry is already in context is
        ``cached_tool_output``, those ids sit in ``context_parents``, and the
        walk crosses it on the context tier. A result recorded with no such
        entry is ``source``. ``trusted`` is not set. The span
        is then kept as ``entry_role`` ``source`` for later calls.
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
                "context": self._context(),
            }
        )
        with self.lock:
            self.untrusted.append({"text": text, "span_id": span_id})
            del self.untrusted[:-MAX_UNTRUSTED_SPANS]
        return recorded

    def handle_server_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
            key = json.dumps(msg["id"])
            with self.lock:
                watched = self.watch_ids.pop(key, None)
            if watched:
                self._record_untrusted(msg.get("result"))
        self._emit(line)

    def _record_untrusted(self, result: Any) -> None:
        texts: List[str] = []
        if isinstance(result, dict):
            for block in result.get("content") or result.get("contents") or []:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    texts.append(block["text"])
            if "structuredContent" in result:
                texts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
        if not texts and result is not None:
            texts.append(json.dumps(result, ensure_ascii=False))
        for text in texts:
            if not text:
                continue
            if self.gate.graph_path:
                self.record_tool_output(text)
            else:
                with self.lock:
                    self.untrusted.append({"text": text, "span_id": self._mint_span_id()})
                    del self.untrusted[:-MAX_UNTRUSTED_SPANS]

    def serve(self) -> int:
        def pump_server() -> None:
            for line in self.server.stdout:
                if line.strip():
                    self.handle_server_line(line)

        t = threading.Thread(target=pump_server, daemon=True)
        t.start()
        for line in self.stdin:
            if line.strip():
                self.handle_client_line(line)
        self.server.stdin.close()
        t.join(timeout=10)
        self.server.wait(timeout=10)
        return self.server.returncode or 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", required=True, help="gate policy JSON (every server tool must be listed)")
    ap.add_argument("--user-request-file", help="file the host writes the user's own words to")
    ap.add_argument("--confirm-command", help="shell command; gets the request JSON on stdin; exit 0 = yes")
    ap.add_argument("--system-prompt", help="optional trusted system text")
    ap.add_argument("--log", help="hash-chained decision log path")
    ap.add_argument("--graph", help="provenance graph path for record_write")
    ap.add_argument("--binary", help="path to the two-key-gate binary")
    ap.add_argument("server", nargs=argparse.REMAINDER, help="-- then the MCP server command")
    a = ap.parse_args(argv)
    server = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not server:
        ap.error("give the MCP server command after --")
    with GateClient(a.policy, binary=a.binary, log_path=a.log, graph_path=a.graph) as gate:
        return McpGateProxy(gate, server, a.user_request_file, a.confirm_command, a.system_prompt).serve()


if __name__ == "__main__":
    sys.exit(main())
