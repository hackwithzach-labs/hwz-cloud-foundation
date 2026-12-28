#!/usr/bin/env python3
"""
scan.py  -  hwz-scan, the AI-APIs-and-MCP posture check for Module 5 (Pillar 2).

Same shape as every scanner in the course (Ch8 hwz-scan, Ch10 hwz-detect,
Ch11 module-04): reading the posture is split from judging it, so the logic is
testable offline.

  collect_live()  turns the deployed tool stack into a plain posture snapshot
                  (is the MCP server authenticated and private, does each tool
                  hold its own least-privilege role, is there a tool allowlist,
                  is egress locked, is the tool-call guardrail wired).
                  Tool roles and egress are read from AWS. The other three
                  run in your code, where AWS can't see them, so they are only
                  the flags in the local file Terraform writes, and the report
                  says so.
  run_checks()    judges the snapshot and returns the gaps.

Unlocked profile -> 5 gaps. Locked profile -> 0. One flag set flips it.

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
    ("mcp-auth", "HIGH",
     "MCP server is unauthenticated. Anyone reachable can drive the tools."),
    ("tool-least-priv", "HIGH",
     "Tools share the model's broad role. One tool can do everything (LLM03)."),
    ("toolcall-guardrail", "HIGH",
     "No guardrail on tool calls or results (tool poisoning, ASI02)."),
    ("tool-allowlist", "MEDIUM",
     "No registered-tool allowlist or argument schema."),
    ("egress-locked", "MEDIUM",
     "Tools have open internet egress (SSRF / exfiltration)."),
]

SNAPSHOT_KEY = {
    "mcp-auth": "mcp_authenticated",
    "tool-least-priv": "tool_least_priv",
    "toolcall-guardrail": "toolcall_guardrail",
    "tool-allowlist": "tool_allowlist",
    "egress-locked": "egress_locked",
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


def collect_live(project: str, region: str) -> dict:
    """Read the real posture: tool roles and egress from AWS, the rest from the
    posture file Terraform writes, checked against the stack it describes."""
    path = os.environ.get("HWZ_MCP_POSTURE", os.path.join(HERE, "posture.json"))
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
    if posture and not posture["egress_locked"]:
        judged["egress_locked"] = (False, "LAB", "off in Terraform (egress_locked = false)")
    elif down:
        judged["egress_locked"] = (None, "AWS", down)
    else:
        judged["egress_locked"] = read(live.judge_egress, posture["vpc_id"])
    proof = lab_flags(("toolcall_guardrail", "tool_allowlist", "mcp_authenticated"))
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
                       "PASS. In AWS, every tool role holds only its own job. "
                       "The other locks are on in your Terraform flags.")


UNLOCKED = {k: False for k in SNAPSHOT_KEY.values()}
LOCKED = {k: True for k in SNAPSHOT_KEY.values()}


def selftest() -> int:
    u = run_checks(UNLOCKED)
    l = run_checks(LOCKED)
    print(f"selftest: unlocked fixture -> {len(u)} gaps (expected 5)")
    print(f"selftest: locked fixture   -> {len(l)} gaps (expected 0)")
    ok = len(u) == 5 and len(l) == 0
    print("selftest: PASS" if ok else "selftest: FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="hwz-scan: AI-APIs-and-MCP posture check.")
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
