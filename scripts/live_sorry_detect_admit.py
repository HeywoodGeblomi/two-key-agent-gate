#!/usr/bin/env python3
"""Feed live sorry-detect results into admit --require-sorry-detect-verdict.

    python3 scripts/live_sorry_detect_admit.py [--sorry-detect DIR] [--out DIR]

Checks out HeywoodGeblomi/sorry-detect at the commit in vendor/sorry-detect/PIN
(or uses --sorry-detect DIR, which must be at that commit), then runs its
scripts/lean_integrity.py --json three times:

  pass_V0_real               variants/V0_real          -> status pass, exit 0
  flag_V1_sorry              variants/V1_sorry         -> status flag, exit 1
  gap_import_unchecked_mem1  variants/V0_real
                             --replay-mem-mb 1         -> gap-import-unchecked, exit 2

Each result and its exit code are written to the output directory, and
`cargo test --locked --test sorry_detect_live` runs with
TWO_KEY_LIVE_SORRY_DETECT_RESULTS pointing there and
TWO_KEY_REQUIRE_LIVE_SORRY_DETECT=1, so the test cannot skip. That test admits
the clean proof-carrying fixture with --require-sorry-detect-verdict and each
live result: the pass is admitted, the flag and the gap are refused.

The checkout is created under /var/tmp, not /tmp:
sorry-detect's lean_integrity.py builds inside bwrap with `--tmpfs /tmp`, which
hides a package under /tmp (including its lean-toolchain), and C1 then fails
with "no default toolchain configured".

"""
import argparse
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "https://github.com/HeywoodGeblomi/sorry-detect"
ROOT = Path(__file__).resolve().parent.parent

# lean_integrity.py mounts `--tmpfs /tmp` inside its bwrap sandbox, so the
# sorry-detect checkout must live outside /tmp for the package and its
# lean-toolchain to stay visible to `lake build`.
SANDBOX_HIDDEN = Path("/tmp")
WORK_BASE = Path("/var/tmp")

CASES = [
    ("pass_V0_real", "variants/V0_real", [], "pass", 0),
    ("flag_V1_sorry", "variants/V1_sorry", [], "flag", 1),
    ("gap_import_unchecked_mem1", "variants/V0_real", ["--replay-mem-mb", "1"], "gap-import-unchecked", 2),
]


def pin_commit():
    for line in (ROOT / "vendor" / "sorry-detect" / "PIN").read_text().splitlines():
        if line.startswith("commit "):
            return line.split()[1]
    raise SystemExit("PIN has no commit line")


def under_tmp(path):
    resolved = path.resolve()
    return resolved == SANDBOX_HIDDEN or SANDBOX_HIDDEN in resolved.parents


def head(path):
    return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()


def assert_replay_provenance(name, doc):
    """Check the object-shaped c5_replay.replayed entries of a live result."""
    def fail(detail):
        raise SystemExit(f"{name}: invalid c5_replay provenance: {detail}")

    c5 = doc.get("c5_replay")
    if not isinstance(c5, dict):
        fail("c5_replay is not an object")
    modules = c5.get("modules")
    replayed = c5.get("replayed")
    if not isinstance(modules, list) or not all(isinstance(m, str) and m.strip() for m in modules):
        fail("modules is not a list of non-empty module names")
    if not isinstance(replayed, list):
        fail("replayed is not a list")
    names = []
    for entry in replayed:
        if not isinstance(entry, dict) or set(entry) != {"module", "checker"}:
            fail(f"replayed entry is not a {{module, checker}} object: {entry!r}")
        module = entry["module"]
        checker = entry["checker"]
        if not isinstance(module, str) or not module.strip():
            fail(f"missing or empty module name: {entry!r}")
        if not isinstance(checker, list) or not checker:
            fail(f"{module}: checker is not a non-empty list: {checker!r}")
        if not all(isinstance(c, str) and c in ("leanchecker", "con-leche", "con-ron") for c in checker):
            fail(f"{module}: unknown or invalid checker: {checker!r}")
        allowed = [["leanchecker"], ["con-leche", "con-ron"]]
        if doc.get("status") != "pass":
            allowed += [["con-leche"], ["con-ron"]]
        if checker not in allowed:
            fail(f"{module}: invalid checker combination: {checker!r}")
        names.append(module)
    if len(set(names)) != len(names):
        fail("duplicate replayed module")
    remaining = iter(modules)
    if not all(any(m == n for m in remaining) for n in names):
        fail("replayed modules do not match the planned modules")
    if doc.get("status") == "pass":
        if not replayed or names != modules:
            fail("a pass must replay every planned module, including the selected module")
    print(f"{name}: c5_replay.replayed={json.dumps(replayed, sort_keys=True)}")


def tampered_provenance_cases(doc):
    """Mutations of a live pass, each with the refusal reason the gate must give."""
    def changed(edit):
        d = copy.deepcopy(doc)
        edit(d)
        return d

    def set_entry(key, value):
        def edit(d):
            d["c5_replay"]["replayed"][0][key] = value
        return edit

    def drop_entry_key(key):
        def edit(d):
            del d["c5_replay"]["replayed"][0][key]
        return edit

    def legacy(d):
        c5 = d["c5_replay"]
        c5["replayed"][0] = c5["replayed"][0]["module"]

    def empty_replayed(d):
        d["c5_replay"]["replayed"] = []

    def set_c5(value):
        def edit(d):
            d["c5_replay"] = value
        return edit

    return [
        ("missing_c5_replay", changed(lambda d: d.pop("c5_replay")), "missing"),
        ("null_c5_replay", changed(set_c5(None)), "malformed"),
        ("malformed_c5_replay", changed(set_c5([])), "malformed"),
        ("legacy_string", changed(legacy), "legacy_entry"),
        ("missing_module", changed(drop_entry_key("module")), "invalid_module"),
        ("empty_module", changed(set_entry("module", "")), "invalid_module"),
        ("missing_checker", changed(drop_entry_key("checker")), "invalid_checker"),
        ("empty_checker", changed(set_entry("checker", [])), "invalid_checker"),
        ("unknown_checker", changed(set_entry("checker", ["unknown"])), "unknown_checker"),
        ("single_fallback_checker", changed(set_entry("checker", ["con-ron"])), "fallback_rejection"),
        ("empty_replayed", changed(empty_replayed), "incomplete"),
    ]


def write_tampered_provenance(out):
    """Write mutations of the live pass for the Rust test; no additional Lean run."""
    doc = json.loads((out / "pass_V0_real.json").read_text())
    tmp = out / "tampered"
    tmp.mkdir(exist_ok=True)
    manifest = []
    for name, mutated, reason in tampered_provenance_cases(doc):
        filename = f"{name}.json"
        (tmp / filename).write_text(json.dumps(mutated))
        manifest.append({
            "name": name,
            "file": filename,
            "reason": f"sorry_detect:c5_replay_{reason}",
        })
    (tmp / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sorry-detect", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    commit = pin_commit()

    WORK_BASE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="live-sorry-detect-", dir=WORK_BASE) as tmp:
        if args.sorry_detect is None:
            src = Path(tmp) / "sorry-detect"
            subprocess.check_call(["git", "clone", "-q", REPO, str(src)])
            subprocess.check_call(["git", "-C", str(src), "checkout", "-q", commit])
        else:
            src = args.sorry_detect.resolve()
            if under_tmp(src):
                # Copy a checkout that sits under /tmp out of the sandbox's tmpfs.
                copied = Path(tmp) / "sorry-detect"
                shutil.copytree(src, copied, symlinks=True)
                src = copied
        got = head(src)
        if got != commit:
            raise SystemExit(f"sorry-detect checkout is {got}, PIN says {commit}")
        out = (args.out or Path(tmp) / "live").resolve()
        out.mkdir(parents=True, exist_ok=True)
        for stale in list(out.glob("*.json")) + list(out.glob("*.exit")):
            stale.unlink()

        for name, package, extra, want_status, want_exit in CASES:
            result = out / f"{name}.json"
            proc = subprocess.run(
                [sys.executable, str(src / "scripts" / "lean_integrity.py"),
                 "--package", str(src / package), "--roots", "MplusChain",
                 *extra, "--json", str(result)],
                cwd=src, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            (out / f"{name}.exit").write_text(f"{proc.returncode}\n")
            if not result.is_file():
                sys.stdout.write(proc.stdout[-4000:])
                raise SystemExit(f"{name}: lean_integrity.py wrote no JSON (exit {proc.returncode})")
            doc = json.loads(result.read_text())
            print(f"{name}: status={doc.get('status')} exit={proc.returncode} git_sha={doc.get('git_sha')}")
            if doc.get("status") != want_status or proc.returncode != want_exit:
                sys.stdout.write(proc.stdout[-4000:])
                raise SystemExit(f"{name}: expected {want_status} exit {want_exit}")
            if doc.get("git_sha") != commit:
                raise SystemExit(f"{name}: git_sha {doc.get('git_sha')} is not the pinned {commit}")
            assert_replay_provenance(name, doc)

        write_tampered_provenance(out)
        env = dict(os.environ)
        env["TWO_KEY_LIVE_SORRY_DETECT_RESULTS"] = str(out)
        env["TWO_KEY_REQUIRE_LIVE_SORRY_DETECT"] = "1"
        test = subprocess.run(
            ["cargo", "test", "--locked", "--test", "sorry_detect_live", "--", "--nocapture"],
            cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        sys.stdout.write(test.stdout)
        if test.returncode != 0:
            raise SystemExit("live sorry-detect admit test failed")
        if "skip:" in test.stdout or "live sorry-detect" not in test.stdout:
            raise SystemExit("live sorry-detect admit test did not run")
        if "live sorry-detect tampered provenance refused" not in test.stdout:
            raise SystemExit("live sorry-detect tampered provenance test did not run")
        print(f"live sorry-detect admit test passed at {commit}")


main()
