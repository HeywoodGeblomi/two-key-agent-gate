#!/usr/bin/env python3
"""Vendor the sorry-detect data the gate's cell tests read, pinned by commit.

    python3 scripts/vendor_sorry_detect.py COMMIT      # (re)write vendor/sorry-detect/
    python3 scripts/vendor_sorry_detect.py --check     # diff vendor/ against upstream at the pinned commit

Vendored, byte for byte, from HeywoodGeblomi/sorry-detect at COMMIT:
  matrix/fixtures.json            (schema 1: checkers C1-C6, fixtures F1-F6, observed verdicts)
  README.md                       (holds the frozen C1-C6 x V1-V5 detect/fooled table)
  variants/V*/MplusChain.lean     (V0 real ... V5 admit)
  fixtures/*/*.lean               (every .lean file named by a fixtures.json row, minus Axioms.lean)
vendor/sorry-detect/PIN records the repo, the commit, and a sha256 per file.
tests/sorry_detect_cells.rs refuses to run if any file differs from PIN.
Nothing is edited after the copy; the file list is derived from fixtures.json.
"""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path

REPO = "https://github.com/HeywoodGeblomi/sorry-detect"
ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "sorry-detect"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def file_list(src):
    rows = json.loads((src / "matrix" / "fixtures.json").read_text())["rows"]
    files = ["matrix/fixtures.json", "README.md"]
    for v in sorted((src / "variants").glob("V*")):
        files.append(f"variants/{v.name}/MplusChain.lean")
    for row in rows:
        d = src / row["path"]
        files += sorted(f"{row['path'].rstrip('/')}/{p.name}" for p in d.glob("*.lean") if p.name != "Axioms.lean")
    return files


def clone(commit, tmp):
    src = Path(tmp) / "src"
    subprocess.check_call(["git", "clone", "-q", REPO, str(src)])
    subprocess.check_call(["git", "-C", str(src), "checkout", "-q", commit])
    return src


def pin_commit():
    for line in (VENDOR / "PIN").read_text().splitlines():
        if line.startswith("commit "):
            return line.split()[1]
    raise SystemExit("PIN has no commit line")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    check = sys.argv[1] == "--check"
    commit = pin_commit() if check else sys.argv[1]
    if len(commit) != 40:
        raise SystemExit("pass the full 40-hex commit")
    with tempfile.TemporaryDirectory() as tmp:
        src = clone(commit, tmp)
        got = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"], text=True).strip()
        assert got == commit, (got, commit)
        files = file_list(src)
        pin = [f"repo {REPO}", f"commit {commit}"]
        bad = []
        for rel in files:
            data = (src / rel).read_bytes()
            pin.append(f"{sha(data)}  {rel}")
            dst = VENDOR / rel
            if check:
                if not dst.is_file() or dst.read_bytes() != data:
                    bad.append(rel)
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
        if check:
            on_disk = sorted(str(p.relative_to(VENDOR)) for p in VENDOR.rglob("*") if p.is_file() and p.name != "PIN")
            if on_disk != sorted(files):
                bad.append("file set differs: " + str(sorted(set(on_disk) ^ set(files))))
            if (VENDOR / "PIN").read_text() != "\n".join(pin) + "\n":
                bad.append("PIN")
            if bad:
                raise SystemExit("vendor/sorry-detect differs from upstream at " + commit + ": " + ", ".join(bad))
            print(f"vendor/sorry-detect matches {commit} ({len(files)} files)")
        else:
            (VENDOR / "PIN").write_text("\n".join(pin) + "\n")
            print(f"vendored {len(files)} files at {commit}")


main()
