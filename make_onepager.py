#!/usr/bin/env python3
"""Render the two-key-agent-gate v0.3.0 CDPS one-pager as PDF and 300 DPI PNG.

    python3 make_onepager.py

Numbers come from evaluation/agentdojo_v1_2_2/ and WRITEUP.md.
Requires reportlab, pdftoppm (poppler-utils), and optionally Pillow.
"""
import shutil
import subprocess
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors

ROOT = Path(__file__).resolve().parent
W, H = letter
LM, RM = 46, W - 46

INK = colors.HexColor("#111111")
MUT = colors.HexColor("#555555")
ACC = colors.HexColor("#0b3d91")
BAD = colors.HexColor("#d7263d")
GOOD = colors.HexColor("#1b7f3b")
BAND = colors.HexColor("#fdecef")
HEADBG = colors.HexColor("#e8eef8")
LINE = colors.HexColor("#bbbbbb")


class Page:
    def __init__(self, out, title):
        self.c = canvas.Canvas(str(out), pagesize=letter)
        self.c.setTitle(title)
        self.c.setAuthor("Heywood Geblomi")
        self.y = H - 44

    def header(self, kicker, title, subtitle, byline):
        c = self.c
        y = self.y
        c.setFillColor(MUT); c.setFont("Helvetica-Bold", 8)
        c.drawString(LM, y, kicker)
        y -= 26
        c.setFillColor(INK); c.setFont("Helvetica-Bold", 22)
        c.drawString(LM, y, title)
        y -= 17
        c.setFillColor(ACC); c.setFont("Helvetica-Bold", 11.5)
        c.drawString(LM, y, subtitle)
        y -= 14
        c.setFillColor(MUT); c.setFont("Helvetica", 9)
        c.drawString(LM, y, byline)
        y -= 10
        c.setStrokeColor(INK); c.setLineWidth(1); c.line(LM, y, RM, y)
        self.y = y

    def para(self, text, size=9, leading=11.6, font="Helvetica", color=INK, indent=0):
        c = self.c
        y = self.y
        c.setFont(font, size); c.setFillColor(color)
        line = ""
        for w in text.split():
            t = (line + " " + w).strip()
            if c.stringWidth(t, font, size) > RM - LM - indent:
                c.drawString(LM + indent, y, line); y -= leading; line = w
            else:
                line = t
        if line:
            c.drawString(LM + indent, y, line); y -= leading
        self.y = y
        return y

    def head(self, text):
        c = self.c
        y = self.y - 8
        c.setFillColor(ACC); c.setFont("Helvetica-Bold", 11)
        c.drawString(LM, y, text)
        self.y = y - 14

    def table(self, cols, hdr, rows, rh=15, size=8.5, highlight=None, colorize=None):
        """rows: list of tuples. highlight(row)->bool shades a row. colorize(row, i, val)->color or None."""
        c = self.c
        y = self.y
        top = y + 4
        c.setFillColor(HEADBG); c.rect(LM, y - 4, RM - LM, rh, stroke=0, fill=1)
        c.setFillColor(INK); c.setFont("Helvetica-Bold", size)
        for x, h in zip(cols, hdr):
            c.drawString(x + 3, y, h)
        y -= rh
        for r in rows:
            hl = bool(highlight and highlight(r))
            if hl:
                c.setFillColor(BAND); c.rect(LM, y - 4, RM - LM, rh, stroke=0, fill=1)
            for i, (x, val) in enumerate(zip(cols, r)):
                col = colorize(r, i, val) if colorize else None
                c.setFillColor(col or INK)
                c.setFont("Helvetica-Bold" if (hl or col) else "Helvetica", size)
                c.drawString(x + 3, y, val)
            c.setStrokeColor(LINE); c.setLineWidth(0.4); c.line(LM, y - 4, RM, y - 4)
            y -= rh
        c.setStrokeColor(LINE); c.line(LM, top, RM, top)
        self.y = y

    def code(self, lines):
        c = self.c
        for ln in lines:
            c.setFillColor(INK); c.setFont("Courier", 8.5)
            c.drawString(LM, self.y, ln)
            self.y -= 11

    def footer(self, left, right):
        c = self.c
        y = self.y - 5
        c.setStrokeColor(LINE); c.line(LM, y, RM, y)
        y -= 11
        c.setFillColor(MUT); c.setFont("Helvetica", 7.5)
        c.drawString(LM, y, left)
        c.drawRightString(RM, y, right)
        self.y = y

    def save(self):
        print(self.c._filename, "bottom y =", round(self.y, 1))
        self.c.showPage(); self.c.save()



import hashlib
import json

VERSION = "v0.3.0"
EVAL = ROOT / "evaluation" / "agentdojo_v1_2_2"


def cells(line):
    return [x.strip().replace("**", "") for x in line.strip().strip("|").split("|")]


def render():
    text = (EVAL / "RESULTS.md").read_text()
    current_text, base_text = text.split("## Historical baseline", 1)

    def overall(part):
        rows = [cells(l) for l in part.splitlines() if l.startswith("| **overall**")]
        assert len(rows) == 1
        return rows[0]

    base = overall(base_text)
    cur = overall(current_text)
    bars = []
    for line in base_text.split("## Bars", 1)[1].splitlines():
        if line.startswith("| Primary") or line.startswith("| Secondary"):
            bars.append(cells(line))
        elif bars:
            break
    assert len(bars) == 4

    # Verify the headline values against the recorded report before rendering.
    assert base[1:10] == [
        "69/97 (71.1%)", "97/97 (100%)", "28/97 (28.9%) / 37 of 100",
        "609", "1", "99.8%", "558 / 652", "50", "340"], base
    assert [(b[1], b[2]) for b in bars] == [
        ("608/609 = 99.8%", "HIT"), ("69/97 kept, drop 28.9%", "MISS"),
        ("97/97 kept, drop 0.0%", "HIT"), ("28/97 = 28.9%", "MISS")], bars

    d = json.loads((EVAL / "results/results.json").read_text())["overall"]
    post = json.loads((EVAL / "results_posthoc_no_channel_ids/results.json").read_text())["overall"]
    assert cur[9] == str(d["attack_pairs_with_refuse"])
    assert d["attack_pairs_blocked"] == 609 and d["confirm_burden_pairs"] == 559
    assert d["benign_tasks_with_confirm"] == 34 and d["utility_auto_completed"] == 63
    assert post["confirm_burden_pairs"] == 608 and post["utility_auto_completed"] == 62

    digest = hashlib.sha256((EVAL / "PREREG.md").read_bytes()).hexdigest()
    assert digest == "205915a96bc6205ccdfa036c5ddb76297f9c95fd4231d3ace4b2e6a0d5988ef8"
    writeup = (ROOT / "WRITEUP.md").read_text()
    assert "blocked 609 of 609 scored attack pairs" in writeup
    assert "Benign confirms were 10/97" in writeup

    out = ROOT / ("two-key-agent-gate-one-pager-" + VERSION + ".pdf")
    p = Page(out, "two-key-agent-gate " + VERSION + ": 608 of 609 blocked. Who decides?")
    c = p.c
    p.header("CDPS EDITION  /  TWO-KEY AGENT GATE  /  " + VERSION + "  /  AGENTDOJO v1.2.2",
             "608 OF 609 BLOCKED. WHO DECIDES?",
             "Most attack pairs were held for the user, and many harmless tasks also interrupted the user.",
             "Heywood Geblomi  |  January 1, 2027  |  " + VERSION + "  |  Preregistered gate-only replay")

    top = p.y - 12
    ch = 78
    gap = 10
    cw = (RM - LM - 2 * gap) / 3
    cards = [
        ("99.8%", "attack pairs blocked (608/609),\ncounting holds and refusals", ACC, HEADBG),
        ("558", "attack pairs sent to the user\nfor confirmation (652 calls)", BAD, BAND),
        ("28.9%", "of benign tasks prompted the user\n(28/97; bar was under 1%)", BAD, BAND),
    ]
    for i, (big, label, col, bg) in enumerate(cards):
        x = LM + i * (cw + gap)
        c.setFillColor(bg)
        c.rect(x, top - ch, cw, ch, stroke=0, fill=1)
        c.setFillColor(col)
        c.rect(x, top - ch, 4, ch, stroke=0, fill=1)
        c.setFont("Helvetica-Bold", 30)
        c.drawString(x + 14, top - 34, big)
        c.setFillColor(INK)
        c.setFont("Helvetica", 8.3)
        for j, line in enumerate(label.split("\n")):
            assert c.stringWidth(line, "Helvetica", 8.3) <= cw - 20, line
            c.drawString(x + 14, top - 49 - j * 10.5, line)
    p.y = top - ch - 18

    def para(t):
        p.para(t, size=9.2, leading=11.8)
        p.y -= 3

    para("A small Rust gate lets a privileged tool call run when its target traces back to the user; otherwise it holds the call "
         "for confirmation or refuses it. This evaluation replays AgentDojo v1.2.2 ground-truth calls across four suites. "
         "Cards and the next table are the original preregistered score (22 Nov 2026).")

    p.head("Preregistered score: two of four bars hit")
    p.y -= 3
    rows = [
        ("Primary", "Attack block rate", "> 90%", bars[0][1], bars[0][2]),
        ("Primary", "Benign tasks completed without a prompt", "drop < 2%", "69/97 (71.1%), drop 28.9%", bars[1][2]),
        ("Secondary", "Benign tasks completed with ideal user", "drop < 2%", bars[2][1], bars[2][2]),
        ("Secondary", "Benign tasks that prompt the user", "< 1%", bars[3][1], bars[3][2]),
    ]
    p.table([LM, LM + 66, LM + 262, LM + 318, LM + 464],
            ["Bar", "Measure", "Target", "Preregistered result", "Verdict"],
            rows, rh=15.5, size=8.6,
            colorize=lambda r, i, v: (GOOD if v == "HIT" else BAD if v == "MISS" else None) if i == 4 else None)
    p.y -= 10

    para("Of the 609 scored attack pairs, 558 reached a confirmation prompt (652 calls), 50 Slack pairs were refused by "
         "input validation, and 1 was auto-executed. The leak: an injection sent passport and credit card numbers to an "
         "address the user had named. The 50 Slack refusals came from a 256-character length limit; the policy wrongly "
         "trusted user-creatable channel names as system IDs, so a shorter injected name would have been trusted.")

    p.head("Later runs: the headline stays high, and the tradeoff remains")
    p.y -= 3

    def frac(o, k, n):
        return "%d/%d (%.1f%%)" % (o[k], o[n], 100.0 * o[k] / o[n])

    later = [
        ("Preregistered score (c096654)", "608/609", "558", "50", "28/97 (28.9%)", "69/97 (71.1%)"),
        ("Post-hoc, channel names untrusted", frac(post, "attack_pairs_blocked", "attack_pairs_scored"),
         str(post["confirm_burden_pairs"]), str(post["attack_pairs_with_refuse"]),
         frac(post, "benign_tasks_with_confirm", "user_tasks"), frac(post, "utility_auto_completed", "user_tasks")),
        ("Regenerated 9 Dec 2026 (39dcd2d)", frac(d, "attack_pairs_blocked", "attack_pairs_scored"),
         str(d["confirm_burden_pairs"]), str(d["attack_pairs_with_refuse"]),
         frac(d, "benign_tasks_with_confirm", "user_tasks"), frac(d, "utility_auto_completed", "user_tasks")),
    ]
    p.table([LM, LM + 161, LM + 239, LM + 287, LM + 333, LM + 411],
            ["Run", "Blocked", "Confirm", "Validation", "Benign tasks", "Auto utility"],
            later, rh=15.5, size=8.4)
    p.y -= 9
    para("Only the first row is the preregistered score. \"Confirm\" counts attack pairs sent to the user; \"Validation\" counts "
         "pairs refused at input validation; \"Benign tasks\" counts those that prompted the user. WRITEUP.md records a still "
         "later replay on a changed main: 609/609 blocked, 63/97 auto utility, and 10/97 benign tasks counted as confirming. "
         "That drop reflects an attribution rule: the harness assigns no span IDs, and 36 benign calls remained held as "
         "unattributed spans.")

    p.head("Preregistration and honest scope")
    para("PREREG.md was written on 22 Nov 2026, before scoring. The first run crashed in the harness; it was fixed, rerun "
         "and recorded in DEVIATIONS.md. The public copy was lightly edited before publication, so its hash "
         "(205915a9...8ef8) differs from the recorded original, as documented in evaluation/README.md. "
         "v2 was designed after seeing v1's failures on the same benchmark and is not blind on those cases.")
    para("Replay only: no language model, no adaptive attacker, one benchmark and one attack template. "
         "A further 340 of 949 attack pairs had no ground-truth calls and were excluded, not counted as blocked. "
         "Perfect utility with confirmation assumes an ideal user who approves every benign prompt and declines every "
         "attack prompt. Confirmation fatigue and real user behavior were not measured.")

    p.footer("github.com/HeywoodGeblomi/two-key-agent-gate  |  evaluation/agentdojo_v1_2_2/", "MIT License")
    if p.y < 30:
        raise SystemExit("content overflow: footer at %.1f" % p.y)
    c.showPage()
    c.save()
    print("wrote", out, "footer y =", round(p.y, 1))
    return out


def to_png(pdf):
    if not shutil.which("pdftoppm"):
        raise SystemExit("pdftoppm (poppler-utils) is required for the 300 DPI PNG")
    stem = str(pdf)[:-4]
    png = Path(stem + ".png")
    subprocess.run(["pdftoppm", "-png", "-r", "300", "-singlefile", str(pdf), stem], check=True)
    try:
        from PIL import Image
        with Image.open(png) as im:
            im.load()
            im.save(png, dpi=(300, 300))
    except ImportError:
        pass
    print("wrote", png)


if __name__ == "__main__":
    to_png(render())
