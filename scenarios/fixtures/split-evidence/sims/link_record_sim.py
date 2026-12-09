"""Offline simulation (no gate changes): exact-token link record + exact-quote check."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
import json, re, itertools
PK=json.load(open(HERE/'packets.json'))
KEY=json.load(open(HERE/'answer_key.json'))['packets']
def body(t):  # strip routing header (up to REF block) so boilerplate headers don't count
    m=re.search(r'^1\. ',t,re.M); return t[m.start():] if m else t
# entity tokens: identifier-like (has digit, or ALLCAPS>=3 w/ hyphen), numbers w/ units, dates
ENT=re.compile(r"\b(?:[A-Z]{2,}[A-Z0-9]*(?:-[A-Z0-9]+)+|[A-Z]{1,5}-?\d[\w-]*|\d[\d,\.]*(?:-[A-Za-z]+)?|[A-Z]{3,}(?: [A-Z]{3,})*)\b")
STOP=set("THE AND FOR NOT ALL ANY SEP OCT ICC POC BDOC".split())
def ents(t): return {e for e in ENT.findall(body(t)) if e not in STOP}
WORD=re.compile(r"[a-z][a-z\-]{3,}")
def words(t): return set(WORD.findall(body(t).lower()))
def report_map(ev,pk): return {r['report_id']:r['text'] for r in PK[ev]['packets'][pk]['reports']}

def link_record(spans, controlling):
    """spans: {source_id:text}. returns shared entity tokens per pair + controlling tokens per span."""
    rec={"controlling":{c:[s for s,t in spans.items() if re.search(r'(?<![\w-])'+re.escape(c)+r'(?![\w-])',t)] for c in controlling}}
    rec["shared_entities"]={f"{a}|{b}":sorted(ents(spans[a])&ents(spans[b])) for a,b in itertools.combinations(spans,2)}
    return rec

for ev,pk,ctrl in (("E01","E01-MS",["27-D"]),("E02","E02-MS",["BF-14"]),("E03","E03-MS",["44-C","GRAY-2"])):
    rm=report_map(ev,pk); a,b=KEY[pk]['minimal_criterion_satisfying_report_sets'][0]
    rec=link_record({a:rm[a],b:rm[b]},ctrl)
    print("=====",pk,"decisive pair",a,b)
    print(" controlling value -> sources containing it:",rec["controlling"])
    sh=rec["shared_entities"][f"{a}|{b}"]; print(" shared entity tokens in decisive pair:",sh)
    # specificity: how many of the 66 report pairs in the packet share each token / any token
    allp={f"{x}|{y}":ents(rm[x])&ents(rm[y]) for x,y in itertools.combinations(rm,2)}
    print(" pairs in packet (of %d) sharing >=1 entity token: %d"%(len(allp),sum(1 for v in allp.values() if v)))
    for t in sh: print("   token %-16r in %d/%d pairs"%(t,sum(1 for v in allp.values() if t in v),len(allp)))
    # does any token in decisive pair that is rare (<=3 pairs) exist?
    rank=sorted(allp,key=lambda k:-len(allp[k])); print(" rank of decisive pair by #shared tokens: %d of %d (size %d)"%(rank.index(f"{a}|{b}")+1,len(allp),len(sh)))
    ww=words(rm[a])&words(rm[b]); print(" shared content words (>=4 letters) count:",len(ww))

print("\n\n######## cleaned (drop paragraph numbers + section headings), rare-token ranking ########")
HEAD={"ACTIONS TAKEN","ASSESSMENT","DETAILS","SCOPE","SITUATION","STATUS","THIS REPORT","EQUIPMENT","RECEIPTS","AIRCRAFT ISSUES"}
def ents2(t): return {e for e in ents(t) if e not in HEAD and not re.fullmatch(r"\d",e) and not e.isupper() or (e.isupper() and '-' in e)}
def ents2(t):
    out=set()
    for e in ents(t):
        if e in HEAD or re.fullmatch(r"\d",e): continue
        if e.isalpha() and e.isupper() and ' ' not in e and e in {"COMSEC"}: pass
        out.add(e)
    return out
for ev,pk in (("E01","E01-MS"),("E02","E02-MS"),("E03","E03-MS")):
    rm=report_map(ev,pk); a,b=KEY[pk]['minimal_criterion_satisfying_report_sets'][0]
    E={r:ents2(t) for r,t in rm.items()}
    pairs={f"{x}|{y}":E[x]&E[y] for x,y in itertools.combinations(rm,2)}
    sc={k:len(v) for k,v in pairs.items()}
    dec=f"{a}|{b}"
    higher=sum(1 for v in sc.values() if v>sc[dec]); tied=sum(1 for k,v in sc.items() if v==sc[dec] and k!=dec)
    nz=sum(1 for v in sc.values() if v)
    print(pk,"decisive pair shared tokens:",sorted(pairs[dec]),"| pairs with >=1 shared token: %d/66 | pairs scoring higher: %d, tied: %d"%(nz,higher,tied))
    top=sorted(sc.items(),key=lambda kv:-kv[1])[:3]; print("   top pairs:",[(k.replace(pk+'-',''),v,sorted(pairs[k])) for k,v in top])
