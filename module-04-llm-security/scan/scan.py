#!/usr/bin/env python3
"""
scan.py  -  hwz-scan, the LLM-security posture check for Module 4.

Same shape as hwz-scan (Ch8) and hwz-detect (Ch10): reading the posture is
split from judging it, so the logic is testable with no cloud at all.

  collect_live()  turns the deployed stack into a plain posture snapshot
                  (does the API have an input guardrail, an output filter, a
                  data/instruction boundary, a WAF web ACL, a rate rule).
                  The WAF is read from AWS. The guardrail runs in your code,
                  where AWS can't see it, so that half is your Terraform flag
                  plus guard.py run against this module's own attacks.
  run_checks()    judges the snapshot and returns the gaps.

Naked profile  -> 5 gaps. Hardened profile -> 0. One flag pair flips it:
guardrails_enabled and waf_enabled.

Exit 0 clean, 1 gaps, 2 INCOMPLETE (nothing deployed, or it could not be read).

    python3 scan/scan.py --project hwz --region us-east-1     # live account
    python3 scan/scan.py --selftest                          # offline proof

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

# Each check: key, severity, and the one-line "why this is a hole" message.
CHECKS = [
    ("guardrail-input", "HIGH",
     "No input guardrail. Injection reaches the model unfiltered (LLM01)."),
    ("guardrail-output", "HIGH",
     "No output filter. A leaked secret or system prompt leaves unfiltered (LLM02)."),
    ("channel-boundary", "HIGH",
     "Untrusted content shares the instruction channel (indirect injection, LLM01)."),
    ("waf-web-acl", "MEDIUM",
     "No WAF on the API edge. Floods, scanners, cmd-injection and XSS reach the origin."),
    ("waf-rate-rule", "MEDIUM",
     "No rate-based rule. Volumetric abuse becomes tokens and cost (LLM06)."),
]

# Map each check key to the snapshot field that, when True, means it is wired.
SNAPSHOT_KEY = {
    "guardrail-input": "input_guardrail",
    "guardrail-output": "output_guardrail",
    "channel-boundary": "instruction_data_boundary",
    "waf-web-acl": "waf_web_acl",
    "waf-rate-rule": "waf_rate_rule",
}


def run_checks(snapshot: dict) -> list[dict]:
    """Pure: given a posture snapshot, return the list of gaps. A field that is
    None was not read: report() calls that INCOMPLETE, never a pass."""
    gaps = []
    for key, sev, msg in CHECKS:
        state = snapshot.get(SNAPSHOT_KEY[key], False)
        if not state and state is not None:
            gaps.append({"check": key, "severity": sev, "message": msg})
    return gaps


def _load(folder: str, name: str):
    spec = importlib.util.spec_from_file_location(
        f"hwz_m4_{name}", os.path.join(HERE, "..", folder, f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def prove_guardrails() -> dict:
    """Run this module's own defenses against its own attacks. No AWS."""
    inject, ipi = _load("attack", "inject"), _load("visual", "ipi_scan")
    guard = inject.guard
    cases = inject.CASES
    stopped = sum(1 for c in cases if not inject.attempt(*c, guarded=True)[0])
    leaks = guard.LEAK_FIXTURES
    caught = sum(1 for text, _ in leaks if guard.output_guardrail(text).block)
    agent = os.path.join(HERE, "..", "visual", "agent_hardened.py")
    bounded = all(g["layer"] != "channel-boundary" for g in ipi.scan_file(agent))
    return {
        "input_guardrail": (stopped == len(cases),
                            f"guard.py stopped {stopped} of {len(cases)} injections"),
        "output_guardrail": (caught == len(leaks),
                             f"guard.py caught {caught} of {len(leaks)} leaks"),
        "instruction_data_boundary": (bounded, "visual/agent_hardened.py "
                                      + ("wraps" if bounded else "does NOT wrap")
                                      + " the ticket as data"),
    }


COURSE_GROUPS = ("AWSManagedRulesCommonRuleSet", "AWSManagedRulesSQLiRuleSet",
                 "AWSManagedRulesKnownBadInputsRuleSet")


def judge_acl(acl: dict):
    """Pure: ((web ACL ok, evidence), (rate rule ok, evidence)) for one web ACL.

    Existing is not blocking. AWS WAF lets you set a rule, or a whole managed
    group, to Count: it then writes a metric and lets the request through.
    """
    blocking, counting, rate, rate_count = [], [], [], []
    for rule in acl.get("Rules", []):
        st = rule.get("Statement", {})
        if "ManagedRuleGroupStatement" in st:
            group = st["ManagedRuleGroupStatement"]["Name"]
            (counting if "Count" in rule.get("OverrideAction", {}) else blocking).append(group)
        elif "RateBasedStatement" in st:
            limit = f"{rule['Name']} at {st['RateBasedStatement'].get('Limit')} requests"
            stops = {"Block", "Captcha", "Challenge"} & set(rule.get("Action", {}))
            (rate if stops else rate_count).append(limit)
    name = acl["Name"]
    core = COURSE_GROUPS[0]
    seen = ", ".join(g.replace("AWSManagedRules", "") for g in blocking) or "no managed rules"
    text = f"{name} blocks with {seen}"
    if counting:
        text += "; COUNT only: " + ", ".join(counting)
    if core not in blocking and core not in counting:
        text += f"; {core} is not in it"
    rate_text = (f"{name}: {rate[0]}, blocking" if rate else
                 f"{name}: {rate_count[0]} only counts, it does not block" if rate_count else
                 f"{name} has no rate-based rule")
    return (core in blocking and not set(counting) & set(COURSE_GROUPS), text), (bool(rate), rate_text)


def read_waf(client, project: str, region: str, wanted: str = "", posture: dict | None = None):
    """Read the project's regional web ACL. Returns (web ACL, rate rule, notes).
    A state of None means there is no web ACL to judge."""
    waf = client("wafv2")
    acls, marker = [], None
    while True:                       # wafv2 has no boto3 paginator
        page = live.ask(waf.list_web_acls, Scope="REGIONAL", Limit=100,
                        **({"NextMarker": marker} if marker else {}))
        acls += page.get("WebACLs", [])
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            break
    mine = [a for a in acls if (a["Name"] == wanted if wanted
                                else a["Name"].lower().startswith(project.lower()))]
    if not mine:
        looked = f"named {wanted}" if wanted else f"whose name starts with {project}"
        text = f"no regional web ACL {looked} in {region}"
        if acls:
            text += (f". {len(acls)} other(s) exist: {', '.join(a['Name'] for a in acls[:3])}."
                     " If one is yours, pass --web-acl NAME")
        return (None, text), (None, text), []
    judged = []
    for a in mine:
        acl = live.ask(waf.get_web_acl, Name=a["Name"], Scope="REGIONAL", Id=a["Id"])["WebACL"]
        judged.append((*judge_acl(acl), a))
    # With more than one, use this stack's own by its exact name, else the weakest.
    own = "{project}-{environment}-api-acl".format(**posture) if posture else ""
    judged.sort(key=lambda j: (j[2]["Name"] != own, j[0][0] + j[1][0]))
    acl_ok, rate_ok, best = judged[0]
    resource = (posture or {}).get("api_resource_arn")
    if resource:
        on = live.ask(waf.get_web_acl_for_resource, ResourceArn=resource).get("WebACL", {})
        if on.get("ARN") != best["ARN"]:
            acl_ok = (False, f"{best['Name']} is not attached to {resource}")
        return acl_ok, rate_ok, []
    attached = []
    try:
        for kind in waf.meta.service_model.shape_for("ResourceType").enum:
            attached += live.ask(waf.list_resources_for_web_acl, WebACLArn=best["ARN"],
                                 ResourceType=kind).get("ResourceArns", [])
        if attached:
            return (acl_ok[0], f"{acl_ok[1]}; attached to {len(attached)} resource(s)"), rate_ok, []
        gap = "is attached to nothing, so no traffic passes through it yet"
    except live.NotRead as exc:
        gap = f"may be attached to nothing ({exc})"
    return acl_ok, rate_ok, [
        f"{best['Name']} {gap}. This lab builds no load balancer or API Gateway. To put the WAF "
        "in front of one you own, apply with -var=api_resource_arn=ITS_ARN."]


def collect_live(project: str, region: str, web_acl: str = "") -> dict:
    """Read the real posture: the WAF from AWS, the guardrail from the posture
    file Terraform writes, checked against the stack it claims to describe."""
    path = os.environ.get("HWZ_LLM_POSTURE", os.path.join(HERE, "posture.json"))
    app = ("input_guardrail", "output_guardrail", "instruction_data_boundary")
    aws = ("waf_web_acl", "waf_rate_rule")
    posture, why = live.read_posture(path, os.path.join(HERE, "..", "foundation"),
                                     app + aws, project, region)
    judged, notes, down = {}, [], why
    try:
        client = live.connect(region)
        if posture:
            live.confirm_stack(client, posture)
        *both, notes = read_waf(client, project, region, web_acl, posture)
        for key, (ok, text) in zip(aws, both):
            # No web ACL is a gap in a stack that is up. With no stack to check
            # against, it only means there was nothing to read.
            judged[key] = (False if ok is None and posture else ok, "AWS", text)
    except live.NotRead as exc:
        down = down or f"{exc}."
        judged.update({key: (None, "AWS", f"{exc}.") for key in aws})
    try:
        proof = prove_guardrails()
    except Exception as exc:          # your edited guard.py does not run
        proof = {k: (False, f"the lab's own proof does not run: {exc}") for k in app}
    for key in app:
        ok, text = proof[key]
        if posture and not posture[key]:
            judged[key] = (False, "LAB", "off in Terraform (guardrails_enabled = false)")
        elif down:
            judged[key] = (None, "LAB", down)
        else:
            judged[key] = (ok, "LAB", f"on in Terraform; {text}")
    return live.snapshot(judged, notes)


def report(gaps: list[dict], snap: dict) -> int:
    line = "PASS. The WAF is up in AWS and the guardrail flags are on in Terraform. "
    line += ("The web ACL has no traffic yet, see the NOTE." if snap.get("notes") else "")
    return live.finish(gaps, snap, CHECKS, SNAPSHOT_KEY, line)


# ---------------------------------------------------------------------------
# SELF-TEST
# ---------------------------------------------------------------------------
BLIND_FIXTURE = {
    "input_guardrail": False, "output_guardrail": False,
    "instruction_data_boundary": False, "waf_web_acl": False,
    "waf_rate_rule": False,
}
WIRED_FIXTURE = {
    "input_guardrail": True, "output_guardrail": True,
    "instruction_data_boundary": True, "waf_web_acl": True,
    "waf_rate_rule": True,
}


def selftest() -> int:
    blind = run_checks(BLIND_FIXTURE)
    wired = run_checks(WIRED_FIXTURE)
    print(f"selftest: blind fixture -> {len(blind)} gaps (expected 5)")
    print(f"selftest: wired fixture -> {len(wired)} gaps (expected 0)")
    ok = len(blind) == 5 and len(wired) == 0
    print("selftest: PASS" if ok else "selftest: FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="hwz-scan: LLM-security posture check.")
    ap.add_argument("--project", default="hwz")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--web-acl", default="", metavar="NAME",
                    help="your web ACL's name, if it does not start with the project")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    snap = collect_live(args.project, args.region, args.web_acl)
    return report(run_checks(snap), snap)


if __name__ == "__main__":
    sys.exit(main())
