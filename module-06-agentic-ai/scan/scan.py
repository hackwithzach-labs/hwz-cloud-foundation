#!/usr/bin/env python3
"""
scan.py  -  hwz-scan, the Agentic-AI posture check for Module 6 (Pillar 3).

Same shape as every scanner in the course (Ch8 hwz-scan, Ch10 hwz-detect,
Ch11 module-04, Ch12 module-05): reading the posture is split from judging it,
so the logic is testable offline with no AWS.

Pillar 2 secured a SINGLE tool call. Pillar 3 secures a LOOP: an agent that
chains many tool calls toward a goal, carrying memory between steps. Every
weakness from Pillar 2 still applies, and the loop adds four of its own --
the goal can be hijacked mid-run, poisoned data can be written to memory and
fire on a later step, the loop can run away, and a chain of individually-small
actions can add up to one irreversible one with no human in the way.

  collect_live()  turns the deployed agent runtime into a plain posture snapshot
                  (is the goal locked, is memory guardrailed, is there a step
                  budget, do tools hold their own least-privilege roles, is
                  there a human approval gate for high-impact actions, and is
                  every step audited into the Ch10 SOC).
                  The tool roles and the audit log group are read from AWS.
                  The other controls run in your agent, where AWS can't see
                  them, so they are only the flags in the local file
                  Terraform writes, and the report says so.
  run_checks()    judges the snapshot and returns the gaps.

Unlocked profile -> 6 gaps. Locked profile -> 0. One flag set flips it.

Exit 0 clean, 1 gaps, 2 INCOMPLETE (nothing deployed, or it could not be read).

    python3 scan/scan.py --project hwz --region us-east-1
    python3 scan/scan.py --selftest

(c) 2026 Vigilantia Technologies INC. HackWithZach. Education/defense only.
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hwzlive as live  # noqa: E402

CHECKS = [
    ("goal-lock", "HIGH",
     "The agent's goal is mutable. Injected content can redirect the run "
     "mid-loop (goal hijacking, LLM01 amplified across steps)."),
    ("memory-guardrail", "HIGH",
     "Agent memory is written unchecked. A poisoned note persists and fires "
     "on a later step (indirect injection through memory, LLM01/LLM05)."),
    ("tool-least-priv", "HIGH",
     "Tools share one broad role across the whole chain. Excessive agency "
     "compounds -- one hijacked step can do everything (LLM03)."),
    ("step-budget", "MEDIUM",
     "No cap on steps or tool calls per run. The loop can run away "
     "(cost/DoS, and more attempts for an attacker)."),
    ("hitl-approval", "HIGH",
     "No human-in-the-loop gate on high-impact/irreversible actions. The "
     "agent can delete, pay, or send with no review (LLM03 / LLM10)."),
    ("run-audit", "MEDIUM",
     "Agent steps and decisions are not audited into the SOC. Autonomous "
     "abuse is invisible after the fact."),
]

SNAPSHOT_KEY = {
    "goal-lock": "goal_locked",
    "memory-guardrail": "memory_guardrail",
    "tool-least-priv": "tool_least_priv",
    "step-budget": "step_budget",
    "hitl-approval": "hitl_approval",
    "run-audit": "run_audit",
}


def run_checks(snapshot: dict) -> list[dict]:
    """A field that is None was not read: report() calls that INCOMPLETE."""
    gaps = []
    for key, sev, msg in CHECKS:
        state = snapshot.get(SNAPSHOT_KEY[key], False)
        if not state and state is not None:
            gaps.append({"check": key, "severity": sev, "message": msg})
    return gaps


def lab_flags(fields) -> dict:
    """Controls that run in your code. No AWS API shows them, so all this scan
    has is the flag in your last terraform apply. It says so on every line."""
    return {k: (True, "on in your Terraform settings. Read from a local file, not from AWS, "
                      "and not tested by this scan") for k in fields}


def judge_audit(client, project: str, group: str):
    """(True/False, evidence): does the log group the audit writes to exist?"""
    names = [g["logGroupName"] for g in live.pages(
        client("logs"), "describe_log_groups", "logGroups", logGroupNamePrefix=group)]
    if group in names:
        return True, f"log group {group} is up; the lab's mock agent writes nothing to it"
    return False, f"log group {group} does not exist, so there is nowhere to audit to"


def collect_live(project: str, region: str) -> dict:
    """Read the real posture: tool roles and the audit log group from AWS, the
    rest from the posture file Terraform writes, checked against the stack it
    describes."""
    path = os.environ.get("HWZ_AGENT_POSTURE", os.path.join(HERE, "posture.json"))
    posture, why = live.read_posture(path, os.path.join(HERE, "..", "foundation"),
                                     tuple(SNAPSHOT_KEY.values()), project, region)
    judged, down = {}, why
    try:
        client = live.connect(region)
        if posture:
            live.confirm_stack(client, posture)
    except live.NotRead as exc:
        client, down = None, down or f"{exc}."

    def read(judge, *args):
        if client is None:
            return None, "AWS", down
        try:
            ok, text = judge(client, project, *args)
            return ok, "AWS", text
        except live.NotRead as exc:
            return None, "AWS", f"{exc}."

    judged["tool_least_priv"] = read(live.judge_tool_roles)
    if posture and not posture["run_audit"]:
        judged["run_audit"] = (False, "LAB", "off in Terraform (run_audit = false)")
    elif down:
        judged["run_audit"] = (None, "AWS", down)
    else:
        judged["run_audit"] = read(judge_audit, posture.get("app_log_group") or "/hwz-lab/app")
    proof = lab_flags(("goal_locked", "memory_guardrail", "step_budget", "hitl_approval"))
    for key, (ok, text) in proof.items():
        if posture and not posture[key]:
            judged[key] = (False, "LAB", f"off in Terraform ({key} = false)")
        elif down:
            judged[key] = (None, "LAB", down)
        else:
            judged[key] = (ok, "LAB", text)
    return live.snapshot(judged)


def report(gaps: list[dict], snap: dict) -> int:
    return live.finish(gaps, snap, CHECKS, SNAPSHOT_KEY,
                       "PASS. In AWS, every tool role holds only its own job. The goal lock, "
                       "memory guard, step budget and human gate are on in your "
                       "Terraform flags.")


UNLOCKED = {k: False for k in SNAPSHOT_KEY.values()}
LOCKED = {k: True for k in SNAPSHOT_KEY.values()}


def selftest() -> int:
    u = run_checks(UNLOCKED)
    l = run_checks(LOCKED)
    print(f"selftest: unlocked fixture -> {len(u)} gaps (expected 6)")
    print(f"selftest: locked fixture   -> {len(l)} gaps (expected 0)")
    ok = len(u) == 6 and len(l) == 0
    print("selftest: PASS" if ok else "selftest: FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(
        description="hwz-scan: Agentic-AI posture check (Pillar 3).")
    ap.add_argument("--project", default="hwz")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    snap = collect_live(args.project, args.region)
    return report(run_checks(snap), snap)


if __name__ == "__main__":
    sys.exit(main())
