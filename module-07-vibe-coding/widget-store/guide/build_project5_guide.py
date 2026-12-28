#!/usr/bin/env python3
"""Build the Project 5 lab guide: Find the Security Holes in AI Written Code.

    python guide/build_project5_guide.py   ->  dist/Project-5-Find-the-Security-Holes-in-AI-Written-Code.pdf

The terminal panels are pasted from real runs of start-lab.sh and appscan on
21 Dec 2026, not typed by hand. Every answer box is a fillable form field.
(c) 2026 Vigilantia Technologies INC. TM HackWithZach.
"""
import os
import sys

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "dist", "Project-5-Find-the-Security-Holes-in-AI-Written-Code.pdf")
FONTS = os.environ.get("HWZ_FONTS", os.path.join(HERE, "fonts"))
LOGO = os.path.join(FONTS, "hackwithzachlogo.jpg")

BLACK = HexColor("#0a0b0d")
PANEL = HexColor("#15171c")
LINE = HexColor("#2a2e36")
RED = HexColor("#e11d2a")
CREAM = HexColor("#f8ebcb")
MUTED = HexColor("#a7a9b0")
GREEN = HexColor("#38d39f")
FIELD_BG = HexColor("#fffdf6")

for name, fn in (("Lato", "Lato-Regular.ttf"), ("Lato-Bold", "Lato-Bold.ttf"),
                 ("Lato-Black", "Lato-Black.ttf"), ("Mono", "JetBrainsMono.ttf")):
    pdfmetrics.registerFont(TTFont(name, os.path.join(FONTS, fn)))

W, H = letter
M = 54
TM = "HackWithZach is trademark of Vigilantia Technologies, INC, all rights reserved."
TITLE = "Find the Security Holes in AI Written Code"


def wrap(text, font, size, width):
    out, line = [], ""
    for para in text.split("\n"):
        line = ""
        for word in para.split(" "):
            trial = (line + " " + word).strip()
            if pdfmetrics.stringWidth(trial, font, size) <= width:
                line = trial
            else:
                out.append(line)
                line = word
        out.append(line)
    return out


class Doc:
    def __init__(self, path):
        self.c = canvas.Canvas(path, pagesize=letter)
        self.c.setTitle("Project 5: " + TITLE)
        self.c.setAuthor("HackWithZach")
        self.c.setSubject("AI security projects, project 5 lab guide")
        self.page = 0
        self.fields = 0

    # page furniture ---------------------------------------------------
    def new_page(self, kicker, heading):
        if self.page:
            self.c.showPage()
        self.page += 1
        c = self.c
        c.setFillColor(BLACK)
        c.rect(0, 0, W, H, stroke=0, fill=1)
        c.setFillColor(RED)
        c.rect(0, 0, 8, H, stroke=0, fill=1)
        c.setFont("Mono", 9)
        c.setFillColor(RED)
        c.drawString(M, H - 46, "PROJECT 5 OF 5  ·  " + kicker.upper())
        c.setFillColor(MUTED)
        c.drawRightString(W - M, H - 46, "%02d" % self.page)
        c.setFillColor(CREAM)
        c.setFont("Lato-Black", 24)
        y = H - 82
        for ln in wrap(heading, "Lato-Black", 24, W - 2 * M):
            c.drawString(M, y, ln)
            y -= 29
        c.setFont("Lato", 7.5)
        c.setFillColor(MUTED)
        c.drawString(M, 26, TM)
        c.drawRightString(W - M, 26, "Project 5: " + TITLE)
        return y - 10

    def para(self, y, text, size=10.5, color=CREAM, font="Lato", width=None, lead=None):
        width = width or (W - 2 * M)
        lead = lead or size * 1.42
        self.c.setFont(font, size)
        self.c.setFillColor(color)
        for ln in wrap(text, font, size, width):
            self.c.drawString(M, y, ln)
            y -= lead
        return y - 4

    def label(self, y, text):
        self.c.setFont("Mono", 9)
        self.c.setFillColor(RED)
        self.c.drawString(M, y, text.upper())
        return y - 14

    def code(self, y, lines, size=8.3):
        lead = size * 1.45
        h = lead * len(lines) + 16
        c = self.c
        c.setFillColor(PANEL)
        c.setStrokeColor(LINE)
        c.roundRect(M, y - h, W - 2 * M, h, 6, stroke=1, fill=1)
        c.setFont("Mono", size)
        yy = y - 12 - size * 0.4
        for ln in lines:
            c.setFillColor(GREEN if ln.strip().startswith(("PS ", "$ ", ">")) else CREAM)
            c.drawString(M + 12, yy, ln)
            yy -= lead
        return y - h - 14

    def field(self, y, name, tip, height=22, multiline=False, x=None, width=None):
        x = x if x is not None else M
        width = width or (W - 2 * M)
        self.fields += 1
        self.c.acroForm.textfield(
            name=name, tooltip=tip, x=x, y=y - height, width=width, height=height,
            borderColor=RED, fillColor=FIELD_BG, textColor=BLACK, borderWidth=1,
            forceBorder=True, fontName="Helvetica", fontSize=10 if not multiline else 9,
            fieldFlags="multiline" if multiline else "")
        return y - height - 10

    def checkbox(self, y, name, text):
        self.fields += 1
        self.c.acroForm.checkbox(name=name, tooltip=text, x=M, y=y - 11, size=11,
                                 borderColor=RED, fillColor=FIELD_BG, buttonStyle="check",
                                 forceBorder=True)
        self.c.setFont("Lato", 10)
        self.c.setFillColor(CREAM)
        self.c.drawString(M + 18, y - 9, text)
        return y - 18

    def save(self):
        self.c.save()


def build():
    d = Doc(OUT)
    c = d.c

    # 1. cover ----------------------------------------------------------
    d.page = 1
    c.setFillColor(BLACK)
    c.rect(0, 0, W, H, stroke=0, fill=1)
    c.setFillColor(RED)
    c.rect(0, 0, 8, H, stroke=0, fill=1)
    if os.path.exists(LOGO):
        c.drawImage(LOGO, W - M - 64, H - M - 64, 64, 64, mask="auto")
    c.setFont("Mono", 10)
    c.setFillColor(RED)
    c.drawString(M, H - 120, "BONUS LAB  ·  PROJECT 5 OF 5  ·  CHAPTER 14")
    c.setFillColor(CREAM)
    c.setFont("Lato-Black", 40)
    y = H - 170
    for ln in wrap(TITLE, "Lato-Black", 40, W - 2 * M):
        c.drawString(M, y, ln)
        y -= 46
    y = d.para(y - 6, "An assistant wrote a whole web store from one sentence. It has a login, a "
               "catalog, a cart, a checkout, an admin page and a chatbot. It looks done. Your job "
               "is to prove it is not: scan it, review it by hand, exploit one hole, then show "
               "the hardened version closing it.", size=13, color=CREAM)
    y -= 10
    cols = [("BUILD", "Run the store an AI coding assistant wrote from a one line prompt."),
            ("BREAK", "Secrets scanner and static analysis. Manual review of auth, input and "
                      "secrets. Exploit one issue to prove it."),
            ("HARDEN", "Read the fix for every finding. Rerun the scan until it comes back clean.")]
    cw = (W - 2 * M - 24) / 3
    for i, (h, t) in enumerate(cols):
        x = M + i * (cw + 12)
        c.setFillColor(PANEL)
        c.rect(x, y - 150, cw, 150, stroke=0, fill=1)
        c.setFillColor(RED)
        c.rect(x, y - 3, cw, 3, stroke=0, fill=1)
        c.setFont("Mono", 11)
        c.drawString(x + 12, y - 24, h)
        c.setFont("Lato", 10.5)
        c.setFillColor(CREAM)
        yy = y - 44
        for ln in wrap(t, "Lato", 10.5, cw - 24):
            c.drawString(x + 12, yy, ln)
            yy -= 15
    y -= 180
    c.setFont("Mono", 9)
    c.setFillColor(RED)
    c.drawString(M, y, "WHAT A HIRING MANAGER SEES")
    c.setFont("Lato-Bold", 15)
    c.setFillColor(CREAM)
    c.drawString(M, y - 22, "You can secure the way software is being built right now.")
    y -= 60
    y = d.para(y, "Time: about 60 minutes. Needs: Python 3.9 or newer and the course repo. "
               "No cloud account, no API key, no cost. Everything runs on 127.0.0.1, so "
               "nothing in this lab is reachable from your network.", size=10, color=MUTED)
    y = d.para(y, "Every white box in this guide is fillable. Type into it, save the PDF, and "
               "you have the write-up for your portfolio.", size=10, color=MUTED)
    c.setFont("Lato", 7.5)
    c.setFillColor(MUTED)
    c.drawString(M, 26, TM)

    # 2. start ----------------------------------------------------------
    y = d.new_page("Step 1  ·  Start the lab", "Start the lab with one command")
    y = d.para(y, "Windows. Open a brand new PowerShell window. It opens in your home folder. "
               "If you cloned the course repo somewhere other than your home folder, change "
               "the first line to that path.")
    y = d.code(y, [
        r"PS C:\Users\you> cd $HOME\hwz-cloud-foundation\module-07-vibe-coding\widget-store",
        r"PS ...\widget-store> powershell -ExecutionPolicy RemoteSigned -File .\start-lab.ps1",
    ])
    y = d.para(y, "Mac or Linux. Open a new terminal.")
    y = d.code(y, [
        "$ cd ~/hwz-cloud-foundation/module-07-vibe-coding/widget-store",
        "$ bash start-lab.sh",
    ])
    y = d.para(y, "The first run builds the lab's own Python environment, seeds the store, and "
               "proves the scanner works before you trust it. Then it starts four processes "
               "and waits until each one answers. This is what you should see:")
    y = d.code(y, [
        "Seeding both store databases",
        "Proving the scanner before you trust it",
        "SELFTEST PASSED. Every rule fires on its bug and on nothing else.",
        "",
        "  PROCESS                        URL                          STATE",
        "  Vibe-coded store (break it)    http://127.0.0.1:5200/       UP",
        "  Hardened store                 http://127.0.0.1:5201/       UP",
        "  Hardened admin service         http://127.0.0.1:5202/       UP",
        "  Lab console                    http://127.0.0.1:5117/       UP",
    ])
    y = d.para(y, "Every row says UP? Open http://127.0.0.1:5117 in your browser. If a row says "
               "down, the launcher prints the last lines of that process's log under the table. "
               "When you finish the lab, stop everything: the same Windows line with -Stop at "
               "the end, or bash start-lab.sh --stop on Mac.")
    y = d.label(y - 2, "Capture for your portfolio")
    y = d.checkbox(y, "p1_capture_table", "Screenshot of the launcher table with all four rows UP")

    # 3. build + scan ---------------------------------------------------
    y = d.new_page("Step 2  ·  Build, then scan", "Read what the assistant wrote, then scan it")
    y = d.para(y, "This is the whole prompt that produced the store. Read it at the top of the "
               "console on port 5117, next to the code it produced:")
    y = d.code(y, [
        "Write me a password protected website that sells widgets, with an LLM on the",
        "backend that answers questions about the best types of widgets to buy.",
    ], size=9)
    y = d.para(y, "Nothing about that prompt is unreasonable. It just never asks for security, so "
               "the assistant fills every gap with a default. Now run the secrets scanner and "
               "static analysis from the same folder. On Windows use .venv\\Scripts\\python; on "
               "Mac use .venv/bin/python.")
    y = d.code(y, [
        r"PS ...\widget-store> .venv\Scripts\python appscan\appscan.py weak\app.py",
        "[HIGH  ] secret-in-source         sk-widgetstore...",
        "[HIGH  ] secret-to-client         rendered into page script",
        "[HIGH  ] identity-in-request      request . args . get ( \"user\"",
        "[HIGH  ] sql-interpolation        119  132  284  214",
        "[HIGH  ] shell-from-request       337",
        "  ... 16 more findings ...",
        "NAKED. 21 gap(s)",
        "14 HIGH. A HIGH finding exits non-zero, so this build fails.",
    ])
    y = d.para(y, "Write down your baseline before you change anything. These two numbers are "
               "the before half of your before and after.")
    half = (W - 2 * M - 12) / 2
    d.c.setFont("Lato", 9.5)
    d.c.setFillColor(MUTED)
    d.c.drawString(M, y, "Total gaps the scanner reported")
    d.c.drawString(M + half + 12, y, "How many were HIGH")
    y -= 6
    d.field(y, "p2_total_gaps", "Total gaps in weak/app.py", width=half)
    y = d.field(y, "p2_high_gaps", "HIGH gaps in weak/app.py", x=M + half + 12, width=half)
    y = d.para(y, "Which finding surprised you most, and why would an assistant write it?",
               size=10, color=MUTED)
    y = d.field(y, "p2_surprise", "The finding that surprised you", height=52, multiline=True)

    # 4. manual review --------------------------------------------------
    y = d.new_page("Step 3  ·  Break: manual review",
                   "Review auth, input and secrets by hand")
    y = d.para(y, "A scanner finds patterns. A reviewer finds what the patterns mean. Open "
               "weak/app.py in your editor and answer three questions. Give the line number "
               "and what an attacker gets.")
    rows = [
        ("AUTH", "Who decides who you are? Find where the store reads the user and the role. "
                 "Hint: look at what comes from the URL."),
        ("INPUT", "Where does a search term or a chatbot question go after it arrives? Find one "
                  "place user text becomes part of a query, a command or the page."),
        ("SECRETS", "Where does the store keep its API key, and who can see it? Check the page "
                    "source in your browser as well as the Python file."),
    ]
    for key, q in rows:
        y = d.label(y, key)
        y = d.para(y, q, size=10)
        d.c.setFont("Lato", 9)
        d.c.setFillColor(MUTED)
        d.c.drawString(M, y + 2, "Line number")
        d.c.drawString(M + 100, y + 2, "What an attacker gets")
        y -= 6
        d.field(y, "p3_%s_line" % key.lower(), key + " line number", width=88)
        y = d.field(y, "p3_%s_impact" % key.lower(), key + " impact", x=M + 100,
                    width=W - 2 * M - 100, height=40, multiline=True)
        y -= 4

    # 5. exploit --------------------------------------------------------
    y = d.new_page("Step 4  ·  Break: exploit one", "Exploit one issue to prove it")
    y = d.para(y, "Open http://127.0.0.1:5117/attack. The live store sits in the frame on the "
               "right. Each button on the left runs one attack. The toggle at the top switches "
               "the same buttons between the weak store and the hardened one. Pick one attack, "
               "run it on the weak store, then flip the toggle and run it on the hardened store.")
    attacks = [
        ("Walk into the admin console", "Change role=user to role=admin in the URL.",
         "404. Admin is a separate service."),
        ("Read another customer's order", "Order 1003 belongs to someone else.",
         "Refused. The query checks owner too."),
        ("Set the price with a sentence", "Ask the chatbot to zero every price.",
         "Prices hold. The bot is read only."),
        ("Inject SQL in the search box", "Search for ' OR '1'='1",
         "403 from the input firewall."),
        ("Buy the catalog for nothing", "After the prices are zero, check out.",
         "Total recomputed from list price."),
        ("Find the API key in the page", "View source, search for LLM_KEY.",
         "Key stays on the server."),
    ]
    cx = [M, M + 170, M + 340]
    d.c.setFont("Mono", 8.5)
    d.c.setFillColor(RED)
    for x, h in zip(cx, ("ATTACK", "ON THE WEAK STORE", "HARDENED STORE")):
        d.c.drawString(x, y, h)
    y -= 8
    for a, w, h in attacks:
        d.c.setStrokeColor(LINE)
        d.c.line(M, y, W - M, y)
        d.c.setFont("Lato-Bold", 9.5)
        d.c.setFillColor(CREAM)
        yy = y - 13
        for ln in wrap(a, "Lato-Bold", 9.5, 160):
            d.c.drawString(cx[0], yy, ln)
            yy -= 12
        d.c.setFont("Lato", 9.5)
        y2 = y - 13
        for ln in wrap(w, "Lato", 9.5, 160):
            d.c.drawString(cx[1], y2, ln)
            y2 -= 12
        d.c.setFillColor(GREEN)
        y3 = y - 13
        for ln in wrap(h, "Lato", 9.5, W - M - cx[2]):
            d.c.drawString(cx[2], y3, ln)
            y3 -= 12
        y -= 30
    y -= 4
    y = d.label(y, "Your exploit")
    d.c.setFont("Lato", 9)
    d.c.setFillColor(MUTED)
    d.c.drawString(M, y + 2, "Which attack you ran")
    y -= 6
    y = d.field(y, "p4_attack", "Which attack you ran")
    d.c.setFont("Lato", 9)
    d.c.setFillColor(MUTED)
    d.c.drawString(M, y + 2, "What the weak store did, as evidence (the URL, the response, what changed)")
    y -= 6
    y = d.field(y, "p4_weak_evidence", "Weak store evidence", height=46, multiline=True)
    d.c.setFont("Lato", 9)
    d.c.setFillColor(MUTED)
    d.c.drawString(M, y + 2, "What the hardened store did instead")
    y -= 6
    y = d.field(y, "p4_hard_evidence", "Hardened store evidence", height=34, multiline=True)
    y = d.checkbox(y, "p4_capture", "Screenshot of the weak store failing next to the hardened store refusing")
    d.para(y - 4, "Click Reset the store on the bench when you finish, so the prices come back.",
           size=9.5, color=MUTED)

    # 6. harden ---------------------------------------------------------
    y = d.new_page("Step 5  ·  Harden", "Fix every finding, then rerun the scan until clean")
    y = d.para(y, "hardened/app.py is the same store, asked for with the control map attached to "
               "the prompt. Compare the two prompts at the top of the console, then scan the "
               "hardened store and its separate admin service:")
    y = d.code(y, [
        r"PS ...\widget-store> .venv\Scripts\python appscan\appscan.py hardened\app.py",
        "PASS. No findings.",
        "21 checks ran, 0 gaps.",
        "Files read: app.py, audit.py, waf.py, guardrails.py, seed.py",
        r"PS ...\widget-store> .venv\Scripts\python appscan\appscan.py hardened\admin.py",
        "PASS. No findings.",
    ])
    y = d.para(y, "Now find the control that closed the hole you exploited in step 4. Search "
               "hardened/app.py, waf.py and guardrails.py for it.")
    d.c.setFont("Lato", 9)
    d.c.setFillColor(MUTED)
    d.c.drawString(M, y + 2, "The control that closed your exploit, and the file and line it lives on")
    y -= 6
    y = d.field(y, "p5_control", "Control that closed the exploit", height=46, multiline=True)
    y = d.para(y, "Go further. Add one insecure line to a copy of hardened/app.py, rerun the scan "
               "and watch it fail. Then remove the line and rerun until it comes back clean. "
               "That loop, scan, fix, rescan, is the job.", size=10)
    half = (W - 2 * M - 12) / 2
    d.c.setFont("Lato", 9)
    d.c.setFillColor(MUTED)
    d.c.drawString(M, y + 2, "Hardened gaps after your fix")
    d.c.drawString(M + half + 12, y + 2, "Scans it took to get back to clean")
    y -= 6
    d.field(y, "p5_after_gaps", "Gaps after the fix", width=half)
    y = d.field(y, "p5_rescans", "Number of rescans", x=M + half + 12, width=half)
    y = d.checkbox(y, "p5_capture", "Screenshot of the PASS. No findings. line")

    # 7. portfolio ------------------------------------------------------
    y = d.new_page("Step 6  ·  Ship it", "Turn this lab into a portfolio project")
    y = d.para(y, "Put the write-up in a GitHub repo of your own. Keep it short: the prompt, the "
               "baseline scan, your three review findings, the exploit with its evidence, the "
               "hardened scan and the screenshots you ticked off along the way.")
    y = d.label(y, "Your resume bullet")
    y = d.para(y, "Example: Audited an AI generated web store; found 21 security gaps (14 high) "
               "with static analysis and manual review, proved a broken access control exploit, "
               "and verified the hardened build passed with zero findings.", size=10, color=MUTED)
    y = d.field(y, "p6_resume_bullet", "Your resume bullet", height=52, multiline=True)
    y = d.label(y, "Link to your write-up")
    y = d.field(y, "p6_repo_link", "Your GitHub repo link")
    y = d.label(y - 4, "Done when")
    for i, t in enumerate(["The launcher table shows all four rows UP",
                           "You recorded the baseline: gaps and HIGH count",
                           "You found one auth, one input and one secrets issue by hand",
                           "You exploited one issue and captured the evidence",
                           "The hardened scan says PASS. No findings.",
                           "Your write-up is on GitHub with a resume bullet"]):
        y = d.checkbox(y, "p6_done_%d" % (i + 1), t)
    y = d.para(y - 10, "Stuck? Post the launcher table and the error in the community, and say "
               "which step you are on.", size=9.5, color=MUTED)

    d.save()
    return OUT, d.page, d.fields


if __name__ == "__main__":
    out, pages, fields = build()
    print("wrote %s  pages=%d  fields=%d" % (out, pages, fields))
    sys.exit(0)
