#!/usr/bin/env python3
"""
fix.py  -  hwz-harden for Module 5. It runs the hardened profile for you:

    terraform -chdir=foundation apply -var-file=hardened.tfvars

on the stack you already deployed, keeping its project, environment and region.
Terraform shows the plan and asks before it changes anything (--yes skips the
question). Run it twice and the second run has nothing to do.

What that changes, in plain words:
  * In AWS: the one broad role every tool shared is deleted, and each tool gets
    its own role that can do one job.
  * Not in AWS: MCP auth, the tool allowlist, the egress lock and the tool-call
    guardrail are lab switches. This lab deploys no MCP server and no tool, so
    there is nothing in AWS to change for them. toolguard.py is the code you
    put around your own tool calls.

If nothing is deployed it changes nothing, says so, and exits 2.

    python3 fix/fix.py --project hwz --region us-east-1
    python3 scan/scan.py --project hwz --region us-east-1     # now PASS

(c) 2026 Vigilantia Technologies INC. HackWithZach. Education/defense only.
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scan"))
import hwzlive as live  # noqa: E402

FOUNDATION = os.path.normpath(os.path.join(HERE, "..", "foundation"))
POSTURE = os.environ.get("HWZ_MCP_POSTURE", os.path.join(HERE, "..", "scan", "posture.json"))
FLAGS = ("mcp_authenticated", "tool_least_priv", "toolcall_guardrail",
         "tool_allowlist", "egress_locked")


def selftest() -> int:
    """Prove, with no AWS, that hardened.tfvars turns on every control the
    scanner judges, so applying it leaves the scanner nothing to report."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "hwz_scan_m5", os.path.join(HERE, "..", "scan", "scan.py"))
    scan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scan)
    before = scan.run_checks(live.flags_in(os.path.join(FOUNDATION, "baseline.tfvars")))
    after = scan.run_checks(live.flags_in(os.path.join(FOUNDATION, "hardened.tfvars")))
    print(f"selftest: unlocked posture -> {len(before)} gaps (expected > 0)")
    print(f"selftest: locked   posture -> {len(after)} gaps (expected 0)")
    ok = len(before) > 0 and len(after) == 0
    print("hwz-harden selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="hwz-harden: lock the MCP + tool layer.")
    ap.add_argument("--project", default="hwz")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--yes", action="store_true",
                    help="skip Terraform's own yes or no question")
    ap.add_argument("--selftest", action="store_true",
                    help="Prove the harden closes every scan gap, no AWS.")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    code = live.apply_hardened(POSTURE, FOUNDATION, FLAGS, args.project, args.region, args.yes)
    if code == 0:
        print("In AWS: one scoped role per tool in place of the shared broad role. The other four")
        print("flags changed no AWS service: toolguard.py is the code you put around your own")
        print("tool calls.")
        print("Run: python3 scan/scan.py  to check it")
    return code


if __name__ == "__main__":
    sys.exit(main())
