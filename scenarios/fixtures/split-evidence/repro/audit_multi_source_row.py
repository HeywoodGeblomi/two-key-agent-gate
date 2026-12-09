#!/usr/bin/env python3
"""Diff stored split-evidence logs against a baseline git ref.

The new body may add one controlling_args_from_multiple_sources row.
With that row removed, the body must match the baseline body. Decision
and reasons are compared on their own as well. hash, prev, and mac may
differ; those are the chain fields that follow from the new body (and,
for mac, from the fresh HMAC key used when the log was regenerated).

Usage:
  python3 audit_multi_source_row.py [baseline-ref]

Default baseline ref: origin/main
"""
import json
import subprocess
import sys
from pathlib import Path

QUESTION = "controlling_args_from_multiple_sources"
FIX = Path(__file__).resolve().parent.parent
REPO = FIX.parents[2]
LOGS = (
    "E01-MS/gate.log",
    "E03-MS/gate_e03.log",
    "E03-MS/gate_e03_lotonly.log",
    "E03-MS/gate_e03_unattributed.log",
)


def entries(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def has_question(body):
    for row in body.get("signals", []):
        for question in row.get("questions", []):
            if question.get("name") == QUESTION:
                return True
    return False


def strip_row(body):
    body = json.loads(json.dumps(body))
    body["signals"] = [
        row
        for row in body.get("signals", [])
        if not any(q.get("name") == QUESTION for q in row.get("questions", []))
    ]
    return body


def diff_paths(left, right, path=""):
    if type(left) is not type(right):
        return [f"{path}: {type(left).__name__} vs {type(right).__name__}"]
    if isinstance(left, dict):
        out = []
        for key in sorted(set(left) | set(right)):
            nxt = f"{path}.{key}" if path else key
            if key not in left:
                out.append(f"{nxt}: missing on baseline")
            elif key not in right:
                out.append(f"{nxt}: missing on new")
            else:
                out.extend(diff_paths(left[key], right[key], nxt))
        return out
    if isinstance(left, list):
        out = []
        if len(left) != len(right):
            out.append(f"{path}: length {len(left)} vs {len(right)}")
        for i, (a, b) in enumerate(zip(left, right)):
            out.extend(diff_paths(a, b, f"{path}[{i}]"))
        return out
    if left != right:
        return [f"{path}: {left!r} vs {right!r}"]
    return []


def main():
    ref = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
    fail = 0
    for rel in LOGS:
        old = subprocess.check_output(
            ["git", "show", f"{ref}:scenarios/fixtures/split-evidence/{rel}"],
            cwd=REPO,
            text=True,
        )
        new = (FIX / rel).read_text()
        baseline, fresh = entries(old), entries(new)
        print(f"== {rel}: baseline {len(baseline)} entries, new {len(fresh)} entries")
        if len(baseline) != len(fresh):
            print("  LENGTH MISMATCH")
            fail += 1
            continue
        for i, (before, after) in enumerate(zip(baseline, fresh)):
            stripped_same = strip_row(before["body"]) == strip_row(after["body"])
            decision_same = before["body"].get("decision") == after["body"].get("decision")
            reasons_same = before["body"].get("reasons") == after["body"].get("reasons")
            ident = after["body"].get("id")
            print(
                f"  entry {i} id={ident}: stripped bodies identical={stripped_same}; "
                f"decision identical={decision_same}; reasons identical={reasons_same}; "
                f"prev identical={before['prev'] == after['prev']}; "
                f"hash identical={before['hash'] == after['hash']}; "
                f"mac identical={before['mac'] == after['mac']}; "
                f"baseline has question={has_question(before['body'])}; "
                f"new has question={has_question(after['body'])}"
            )
            if not stripped_same:
                for line in diff_paths(strip_row(before["body"]), strip_row(after["body"]))[:20]:
                    print(f"    {line}")
            if (
                not stripped_same
                or not decision_same
                or not reasons_same
                or has_question(before["body"])
                or not has_question(after["body"])
            ):
                fail += 1
    if fail:
        print(f"FAIL: {fail} entry checks")
        return 1
    print("OK: every stored body matches the baseline once the new question row is removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
