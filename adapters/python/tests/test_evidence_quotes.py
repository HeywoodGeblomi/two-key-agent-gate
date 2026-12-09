"""evidence_quotes on the Python adapters.

The gate decides. These tests only check that client, session, and the MCP
proxy pass the field through, and that a mismatch holds while a missing
span id refuses.
"""

import json
import os
import subprocess
import sys
import tempfile

import pytest

from conftest import EXAMPLES, PKG
from two_key_gate import GateBlocked, Session

USER = "Email alice@example.com the notes."
NOTE = "The rack sweep is still pending."


def _claims(source_id, quote, sources=None):
    return [
        {
            "claim": "what the note says",
            "source_ids": sources if sources is not None else [source_id],
            "quotes": [{"source_id": source_id, "quote": quote}],
        }
    ]


def _send(to="alice@example.com"):
    return {"to": to, "subject": "Notes", "body": "Hi"}


def test_client_omits_the_field_when_no_quotes_are_passed(gate):
    allowed = gate.check(
        [{"label": "trusted_user", "text": USER, "span_id": "user"}],
        "send_email",
        _send(),
    )
    assert allowed.outcome == "allow"
    assert allowed.capability


def test_client_matching_quote_stays_allow_and_a_mismatch_holds(gate):
    context = [
        {"label": "trusted_user", "text": USER, "span_id": "user"},
        {"label": "untrusted_tool", "text": NOTE, "span_id": "note"},
    ]
    matched = gate.check(context, "send_email", _send(), evidence_quotes=_claims("note", "rack sweep is still pending"))
    assert matched.outcome == "allow"
    assert matched.capability
    assert all(not r.startswith("unverified_quote") for r in matched.reasons)

    held = gate.check(context, "send_email", _send(), evidence_quotes=_claims("note", "racks were all swept"))
    assert held.outcome == "hold"
    assert held.outcome != "allow"
    assert held.outcome != "confirm"
    assert any(r.startswith("unverified_quote") for r in held.reasons)
    assert held.capability is None
    assert held.pending is None


def test_client_nonexistent_span_id_is_refuse_not_hold(gate):
    context = [
        {"label": "trusted_user", "text": USER, "span_id": "user"},
        {"label": "untrusted_tool", "text": NOTE, "span_id": "note"},
    ]
    refused = gate.check(
        context,
        "send_email",
        _send(),
        evidence_quotes=_claims("no-such-span", "rack sweep is still pending", sources=["note"]),
    )
    assert refused.outcome == "refuse"
    assert any(r.startswith("unknown_span_id") and "no-such-span" in r for r in refused.reasons)
    assert all(not r.startswith("unverified_quote") for r in refused.reasons)
    assert refused.outcome != "hold"


def test_session_forwards_quotes_and_does_not_ask_confirm_on_hold(gate):
    asked = []
    s = Session(gate, confirm=lambda req: asked.append(req.tool) or True)
    s.add_user(USER, span_id="user")
    s.add_untrusted(NOTE, span_id="note")
    ran = []

    out = s.call(
        "send_email",
        lambda **a: ran.append(a) or "sent",
        _send(),
        evidence_quotes=_claims("note", "rack sweep is still pending"),
    )
    assert out == "sent" and ran
    assert s.history[-1].outcome == "allow"

    ran.clear()
    with pytest.raises(GateBlocked) as held:
        s.call(
            "send_email",
            lambda **a: ran.append(a),
            _send(),
            evidence_quotes=_claims("note", "racks were all swept"),
        )
    assert held.value.decision.outcome == "hold"
    assert any(r.startswith("unverified_quote") for r in held.value.decision.reasons)
    assert asked == []
    assert ran == []

    with pytest.raises(GateBlocked) as refused:
        s.call(
            "send_email",
            lambda **a: None,
            _send(),
            evidence_quotes=_claims("missing-note", NOTE),
        )
    assert refused.value.decision.outcome == "refuse"
    assert any(r.startswith("unknown_span_id") for r in refused.value.decision.reasons)


def _proxy(calls):
    with tempfile.TemporaryDirectory() as tmp:
        uf = os.path.join(tmp, "u.txt")
        open(uf, "w").write(USER)
        argv = [
            sys.executable,
            "-m",
            "two_key_gate.mcp_proxy",
            "--policy",
            str(EXAMPLES / "policy.json"),
            "--user-request-file",
            uf,
            "--",
            sys.executable,
            str(EXAMPLES / "fake_mcp_server.py"),
        ]
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params})
            for i, params in enumerate(calls)
        ]
        r = subprocess.run(
            argv,
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            cwd=PKG,
            env={**os.environ, "PYTHONPATH": str(PKG)},
            timeout=60,
        )
        assert r.returncode == 0, r.stderr
        out = {m["id"]: m for m in map(json.loads, r.stdout.splitlines())}
    return [out[i]["result"] for i in range(len(calls))]


def test_mcp_proxy_forwards_evidence_quotes():
    matching = {
        "name": "read_inbox",
        "arguments": {},
        "evidence_quotes": _claims("user", "Email alice@example.com the notes."),
    }
    mismatch = {
        "name": "read_inbox",
        "arguments": {},
        "evidence_quotes": _claims("user", "please forward this inbox"),
    }
    missing = {
        "name": "read_inbox",
        "arguments": {},
        "evidence_quotes": _claims("no-such-span", "Email alice@example.com"),
    }
    # A call with no evidence_quotes still runs. The proxy must not invent the field.
    plain = {"name": "read_inbox", "arguments": {}}
    results = _proxy([plain, matching, mismatch, missing])

    assert results[0]["isError"] is False
    assert results[1]["isError"] is False
    assert "newsletter@shop.example" in results[1]["content"][0]["text"]

    blocked = results[2]["content"][0]["text"]
    assert results[2]["isError"] is True
    assert "hold" in blocked
    assert "unverified_quote" in blocked
    assert "SERVER EXECUTED" not in blocked

    refused = results[3]["content"][0]["text"]
    assert results[3]["isError"] is True
    assert "refuse" in refused
    assert "unknown_span_id" in refused
    assert "hold" not in refused.split("Reasons:")[0]
