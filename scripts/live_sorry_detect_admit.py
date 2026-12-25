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
        print(f"live sorry-detect admit test passed at {commit}")


main()
