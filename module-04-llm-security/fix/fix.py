#!/usr/bin/env python3
"""
fix.py  -  hwz-harden for Module 4. It runs the hardened profile for you:

    terraform -chdir=foundation apply -var-file=hardened.tfvars

on the stack you already deployed, keeping its project, environment and region.
Terraform shows the plan and asks before it changes anything (--yes skips the
question). Run it twice and the second run has nothing to do.

What that changes, in plain words:
  * In AWS: it creates the web ACL, with its managed rule groups and rate rule
    set to block. The web ACL bills while it is up, so destroy at session end.
  * Not in AWS: guardrails_enabled is a lab switch. It records that you turned
    the guardrail on. guard.py is the code you put around your own model call.
    To use a managed Bedrock Guardrail instead, create it and call it yourself.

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
POSTURE = os.environ.get("HWZ_LLM_POSTURE", os.path.join(HERE, "..", "scan", "posture.json"))
FLAGS = ("input_guardrail", "output_guardrail", "instruction_data_boundary",
         "waf_web_acl", "waf_rate_rule")


def main() -> int:
    ap = argparse.ArgumentParser(description="hwz-harden: enable the LLM guardrail + WAF.")
    ap.add_argument("--project", default="hwz")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--yes", action="store_true",
                    help="skip Terraform's own yes or no question")
    args = ap.parse_args()
    code = live.apply_hardened(POSTURE, FOUNDATION, FLAGS, args.project, args.region, args.yes)
    if code == 0:
        print("In AWS: the web ACL and its rate rule. It is attached to nothing until you set")
        print("api_resource_arn. The guardrail flags changed no AWS service: guard.py is the")
        print("code you put around your own model call.")
        print("Run: python3 scan/scan.py  to check it")
    return code


if __name__ == "__main__":
    sys.exit(main())
