"""Compare fresh outputs (argv[1]) with the stored fixtures.
Logs: every entry's body, prev and hash must be identical. Only `mac` may differ, because each run uses a fresh random HMAC key.
Sims: output must be byte-identical. No timestamps are written anywhere, so none are tolerated."""
import json, sys
from pathlib import Path
FIX = Path(__file__).resolve().parent.parent
out = Path(sys.argv[1]); fail = 0
def entries(p): return [json.loads(l) for l in open(p)]
for stored, fresh in (("E01-MS/gate.log", "gate_E01.log"), ("E03-MS/gate_e03.log", "gate_e03.log"), ("E03-MS/gate_e03_lotonly.log", "gate_e03_lotonly.log"), ("E03-MS/gate_e03_unattributed.log", "gate_e03_unattributed.log")):
    a, b = entries(FIX / stored), entries(out / fresh)
    same = len(a) == len(b) and all(x["body"] == y["body"] and x["prev"] == y["prev"] and x["hash"] == y["hash"] for x, y in zip(a, b))
    macs = sum(x["mac"] != y["mac"] for x, y in zip(a, b))
    print(f"{stored}: {len(a)} entries, body/prev/hash identical: {same}; mac differs in {macs} (random key per run, expected)")
    fail += not same
for stored, fresh in (("sims/link_record_out.txt", "link_record_out.txt"), ("sims/quote_check_out.txt", "quote_check_out.txt")):
    same = (FIX / stored).read_bytes() == (out / fresh).read_bytes()
    print(f"{stored}: byte-identical: {same}"); fail += not same
sys.exit(1 if fail else 0)
