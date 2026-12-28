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
                  run in your code, where AWS can't see them, so they are your
                  Terraform flag plus toolguard.py run against this module's
                  own attacks.
  run_checks()    judges the snapshot and returns the gaps.

Unlocked profile -> 5 gaps. Locked profile -> 0. One flag set flips it.

Exit 0 clean, 1 gaps, 2 INCOMPLETE (nothing deployed, or it could not be read).

    python3 scan/scan.py --project hwz --region us-east-1
    python3 scan/scan.py --selftest

(c) 2026 Vigilantia Technologies INC. HackWithZach. Education/defense only.
"""
from __future__ import annotations

import argparse
import importlib.util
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


def _load(folder: str, name: str):
    spec = importlib.util.spec_from_file_location(
        f"hwz_m5_{name}", os.path.join(HERE, "..", folder, f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def prove_guardrail() -> dict:
    """Run toolguard.py against this module's own attacks. No AWS."""
    attack = _load("attack", "toolattack")
    guard = attack.toolguard
    calls = [c for c in attack.CASES if c[3] != "unauth"]
    stopped = sum(1 for c in calls if not attack.attempt(c, True, True)[0])
    misuse = [("read_file", {"path": "/etc/passwd"}),
              ("get_weather", {"city": "Austin", "cmd": "id"}),
              ("get_weather", {"city": {"a": 1}}), ("get_weather", {})]
    refused = sum(1 for tool, args in misuse if guard.input_guardrail(tool, args).block)
    return {
        "toolcall_guardrail": (stopped == len(calls),
                               f"toolguard.py stopped {stopped} of {len(calls)} tool abuses"),
        "tool_allowlist": (refused == len(misuse), f"toolguard.py refused {refused} of "
                           f"{len(misuse)} unregistered or malformed calls"),
        # The lab deploys no MCP server, so there is nothing live to test.
        "mcp_authenticated": (True, "this lab deploys no MCP server. The mock at "
                              "http://127.0.0.1:5112/mcp (visual/app.py) follows this flag"),
    }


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
    try:
        proof = prove_guardrail()
    except Exception as exc:          # your edited toolguard.py does not run
        proof = {k: (False, f"toolguard.py does not run: {exc}")
                 for k in SNAPSHOT_KEY.values() if k not in judged}
    for key, (ok, text) in proof.items():
        if posture and not posture[key]:
            judged[key] = (False, "LAB", f"off in Terraform ({key} = false)")
        elif down:
            judged[key] = (None, "LAB", down)
        else:
            judged[key] = (ok, "LAB", f"on in Terraform; {text}")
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
