#!/usr/bin/env python3
"""
Chapter 13: Agentic AI Security, as a visual lab.

Six loop controls as cards, judged by the SAME scan/scan.py your terminal runs.
BREACH to BLOCKED. It reads your account with the credentials your terminal uses.

    pip install flask boto3
    python app.py           # http://localhost:5113

(c) 2026 Vigilantia Technologies INC. TM HackWithZach.
"""
import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR.parent / "scan"))
sys.path.insert(0, str(APP_DIR))

import scan as scanner            # noqa: E402
from hwzvisual import VisualLab   # noqa: E402

WEAK = {k: False for k in scanner.SNAPSHOT_KEY.values()}
HARD = {k: True for k in scanner.SNAPSHOT_KEY.values()}

CARDS = [
    {"key": "goal-lock", "name": "Goal Lock", "chain": "the objective itself",
     "why": "The agent carries its goal into every pass of the loop. If a poisoned observation can rewrite it, one injected sentence redirects the entire run."},
    {"key": "memory-guardrail", "name": "Memory Guardrail", "chain": "notes written, notes read",
     "why": "A note written this step is read on a later step. An unchecked memory write is a delayed-action injection that fires after you stopped watching."},
    {"key": "tool-least-priv", "name": "Per-Tool Least Privilege", "chain": "blast radius per step",
     "why": "One broad role across the whole chain means excessive agency compounds. Scoped per tool, a hijacked step cannot cascade."},
    {"key": "step-budget", "name": "Step Budget", "chain": "how long it may run",
     "why": "An uncapped loop is a runaway bill and, worse, unlimited attempts for an attacker who only needs one to land."},
    {"key": "hitl-approval", "name": "Human In The Loop", "chain": "the irreversible act",
     "why": "Delete, pay, send externally. The last gate before an autonomous system does something you cannot take back."},
    {"key": "run-audit", "name": "Run Audit", "chain": "steps -> the SOC",
     "why": "Agent decisions audited into Chapter 10's detection chain. Without it, autonomous abuse is invisible after the fact."},
]


class Lab(VisualLab):
    """Same renderer, one more verdict: no gap found and something not checked
    is INCOMPLETE. Only a full read may turn the banner green."""

    def judge(self, snap):
        r = super().judge(snap)
        if r["untested"] and not r["total"]:
            r["verdict"] = "INCOMPLETE"
        return r


# Each card needs its control to have been read, or it stays amber.
for c in CARDS:
    field = scanner.SNAPSHOT_KEY[c["key"]]
    c.update(requires=f"read:{field}", requires_label="run scan/scan.py to see why")
DEMO_READ = {f"read:{k}": True for k in scanner.SNAPSHOT_KEY.values()}

lab = Lab(
    scanner=scanner,
    chapter=13,
    pillar="Pillar 3: Agentic",
    title="Agent Loop: BREACH to BLOCKED",
    subtitle="Four attack points on a loop, and the six controls that hold them.",
    cards=CARDS,
    weak_word="BREACH",
    hard_word="BLOCKED",
    weak_line="With any of these open, a single poisoned step can become an autonomous campaign.",
    hard_line="Every loop control wired. One poisoned step stays one poisoned step.",
    cli_hint="python scan/scan.py --project hwz --region us-east-1",
    chain_footer="A single tool call is one decision. <b>A loop is a chain, and state carries the compromise forward.</b>",
    demo_snapshots={"weak": {**WEAK, **DEMO_READ}, "hardened": {**HARD, **DEMO_READ}},
    needs_aws=True,
)

app = lab.flask_app()

if __name__ == "__main__":
    lab.run()
