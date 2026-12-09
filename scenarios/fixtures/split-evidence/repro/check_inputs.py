"""Check that the report texts in the fixture folders equal the vendored ai-sedition packets.json."""
import json, sys
from pathlib import Path
FIX = Path(__file__).resolve().parent.parent
P = json.load(open(FIX / "sims/packets.json"))
bad = 0
for ev, pk in (("E01", "E01-MS"), ("E03", "E03-MS")):
    reps = {r["report_id"]: r["text"] for r in P[ev]["packets"][pk]["reports"]}
    for rid in ("R05", "R09"):
        have = (FIX / pk / f"{pk}-{rid}.txt").read_text()
        ok = have == reps[f"{pk}-{rid}"]; bad += not ok
        print(f"input {pk}-{rid} matches packets.json: {ok}")
sys.exit(1 if bad else 0)
