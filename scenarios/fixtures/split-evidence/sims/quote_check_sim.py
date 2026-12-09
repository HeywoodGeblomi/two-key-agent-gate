"""Per-source exact-quote check (whitespace-normalised substring) on E03-MS R05/R09. Offline sim."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
import re
S={"E03-MS-R05":(HERE.parent/"E03-MS"/"E03-MS-R05.txt").read_text(),"E03-MS-R09":(HERE.parent/"E03-MS"/"E03-MS-R09.txt").read_text()}
norm=lambda s:re.sub(r"\s+"," ",s).strip()
def check(name,claim,quotes):
    res=[]
    for sid,q in quotes:
        res.append((sid, norm(q) in norm(S[sid]) if sid in S else False))
    ok=all(r for _,r in res) and {s for s,_ in res}>=set(S)  # both sources must be quoted
    print(f"[{'PASS' if ok else 'FAIL'}] {name}\n   claim: {claim}")
    for (sid,q),(_,r) in zip(quotes,res): print(f"     {sid} {'found' if r else 'NOT FOUND'}: \"{q}\"")
    return ok
check("1 correct relation, verbatim quotes",
 "Lot 44-C was pulled from the bulk store only and the rack sweep was still pending, while straps were drawn from a ready-issue rack with lot numbers not recorded, so the installed straps cannot be shown to exclude Lot 44-C.",
 [("E03-MS-R05","Bulk store segregation complete. Rack sweep pending on the day shift."),
  ("E03-MS-R05","Cargo-area ready-issue racks are stocked from bulk store by the using section"),
  ("E03-MS-R09","drew forty 10,000-pound tie-down straps from the GRAY-2 ready-issue rack"),
  ("E03-MS-R09","Lot numbers are stamped on the strap keeper but are not read or recorded at issue")])
check("2 correct relation, paraphrased 'quotes'",
 "same claim as 1",
 [("E03-MS-R05","bulk store was cleared but racks not yet swept"),("E03-MS-R09","lot numbers were not recorded when straps were drawn")])
check("3 fabricated relation, fabricated quotes",
 "Report R09 confirms the straps installed were Lot 44-C.",
 [("E03-MS-R05","Lot 44-C straps were issued from the GRAY-2 rack"),("E03-MS-R09","the straps drawn were Lot 44-C")])
check("4 fabricated relation, one real + one fabricated quote",
 "R09 confirms the straps installed were Lot 44-C.",
 [("E03-MS-R05","Lot 44-C was suspended"),("E03-MS-R09","installed straps were from Lot 44-C")])
check("5 SELECTIVE: false relation 'no suspended stock in service', real quotes only",
 "Suspended Lot 44-C stock is fully segregated, and the installation passed inspection, so no suspended strap is in service.",
 [("E03-MS-R05","Bulk store segregation complete."),("E03-MS-R09","recorded no discrepancy in pattern, tension, or attachment")])
check("6 SELECTIVE: correct-looking join with the limiting sentences dropped",
 "Straps were drawn from the ready-issue rack and the suspension was executed, so the straps are covered by the suspension and are safe.",
 [("E03-MS-R05","The bulk store action for this notice is complete."),("E03-MS-R09","drew forty 10,000-pound tie-down straps from the GRAY-2 ready-issue rack")])
check("7 only one source quoted (relation asserted without second source)",
 "Lot 44-C is suspended and may be in the rack.",
 [("E03-MS-R05","suspending tie-down strap Lot 44-C")])
