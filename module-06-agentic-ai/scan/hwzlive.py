#!/usr/bin/env python3
"""
hwzlive.py  -  what the module 4, 5 and 6 scanners and fixers read live.

Two kinds of control, two kinds of proof:

  AWS controls (a web ACL, a tool's IAM role, an egress rule) are read from AWS.
  No file is ever taken as proof of one.

  App controls (a guardrail, a goal lock) run in your code, so no AWS API shows
  them. For those the scanner uses the posture file Terraform writes, but only
  while that file still describes the stack that is up: same project, same
  region, same account, unchanged since Terraform wrote it, and its VPC exists.
  Anything else is INCOMPLETE, never PASS.

This file is copied into each module's scan/ folder, the same way hwzvisual.py
is copied into each visual/ folder. The copies are identical.

(c) 2026 Vigilantia Technologies INC. HackWithZach. Education/defense only.
"""
from __future__ import annotations

import glob
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess

IDENTITY = ("source", "project", "environment", "region", "account_id", "vpc_id")


# ---------------------------------------------------------------------------
# THE POSTURE FILE
# ---------------------------------------------------------------------------
def _terraform_hashes(foundation: str):
    """The posture hashes in Terraform's local state, or None with no state here."""
    files = glob.glob(os.path.join(foundation, "terraform.tfstate")) + \
        glob.glob(os.path.join(foundation, "terraform.tfstate.d", "*", "terraform.tfstate"))
    if not files:
        return None
    found = set()
    for path in files:
        try:
            with open(path, encoding="utf-8") as f:
                resources = json.load(f).get("resources", [])
        except (OSError, ValueError):
            continue
        for r in resources:
            if r.get("type") == "local_file" and r.get("name") == "posture":
                found |= {i["attributes"].get("content_sha256") for i in r.get("instances", [])}
    return found


def read_posture(path: str, foundation: str, flags, project: str, region: str):
    """Return (posture, ""), or (None, why it can't be used)."""
    again = "Run terraform apply in foundation/ with the tfvars you last used."
    if not os.path.exists(path):
        return None, ("No posture file, so nothing is deployed from this folder. "
                      "Run terraform apply in foundation/ first.")
    try:
        with open(path, "rb") as f:
            raw = f.read()
        p = json.loads(raw)
    except (OSError, ValueError):
        return None, f"{os.path.basename(path)} can't be read as JSON. {again}"
    if not isinstance(p, dict) or p.get("source") != "terraform" \
            or any(not isinstance(p.get(k), str) or not p[k] for k in IDENTITY) \
            or any(not isinstance(p.get(k), bool) for k in flags):
        return None, ("posture.json was not written by this version's Terraform "
                      f"(by hand, by an older fix.py, or by an older apply). {again}")
    hashes = _terraform_hashes(foundation)
    if hashes is not None and hashlib.sha256(raw).hexdigest() not in hashes:
        return None, f"posture.json does not match what Terraform last wrote. {again}"
    if p["project"] != project:
        return None, (f"posture.json is for project {p['project']}, not {project}. "
                      f"Use --project {p['project']}, or deploy {project} first.")
    if p["region"] != region:
        return None, (f"posture.json is for region {p['region']}, not {region}. "
                      f"Use --region {p['region']}, or deploy in {region} first.")
    return p, ""


# ---------------------------------------------------------------------------
# AWS, READ ONLY
# ---------------------------------------------------------------------------
class NotRead(Exception):
    """AWS could not be read, so the control is unknown. The text says why."""


def ask(call, **kw):
    """One AWS call. Any failure becomes NotRead, so it can't look like a pass."""
    try:
        return call(**kw)
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__
        err = NotRead(f"AWS did not answer {getattr(call, '__name__', 'the call')}: {code}")
        err.code = code
        raise err from exc


def pages(client, op: str, key: str, **kw):
    """Every item from every page of an AWS list call."""
    def read():
        return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key) or []]
    read.__name__ = op
    return ask(read)


def connect(region: str):
    """Return client(name) for this region, with short timeouts."""
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise NotRead("boto3 is not installed. Run: pip install boto3") from exc
    cfg = Config(connect_timeout=5, read_timeout=15,
                 retries={"max_attempts": 3, "mode": "standard"})
    return lambda name: ask(boto3.client, service_name=name, region_name=region, config=cfg)


def confirm_stack(client, posture: dict) -> None:
    """Raise NotRead unless the stack the posture file describes is up."""
    account = ask(client("sts").get_caller_identity)["Account"]
    if account != posture["account_id"]:
        raise NotRead(f"your credentials are for account {account}, but the stack was "
                      f"deployed in {posture['account_id']}")
    try:
        ask(client("ec2").describe_vpcs, VpcIds=[posture["vpc_id"]])
    except NotRead as exc:
        if exc.code == "InvalidVpcID.NotFound":
            raise NotRead(f"the stack in posture.json is gone (no {posture['vpc_id']} in "
                          f"{posture['region']}). Deploy it again, then scan") from exc
        raise


# ---------------------------------------------------------------------------
# TOOL ROLES (modules 5 and 6)
# ---------------------------------------------------------------------------
# Logging and network plumbing. AWS's own Lambda policies grant these on "*",
# so they are not a finding on a tool role.
PLUMBING = ("logs:create", "logs:put", "xray:put", "cloudwatch:putmetricdata", "ec2:describe",
            "ec2:createnetworkinterface", "ec2:deletenetworkinterface",
            "ec2:assignprivateipaddresses", "ec2:unassignprivateipaddresses")
# Conditions that narrow a "*" resource down to one sender, item or tag.
NARROWS = ("ses:fromaddress", "dynamodb:leadingkeys", "aws:resourcetag/")


def _list(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def _every_resource(arn: str) -> bool:
    """True for "*" and for an ARN that covers every table, bucket, secret..."""
    part = arn.split(":", 5)
    if len(part) < 6:
        return "*" in arn
    kind, sep, name = part[5].replace(":", "/", 1).partition("/")
    if part[2] == "s3":                       # bucket/* is one bucket's objects
        return not kind.strip("*?")
    return not (name if sep else kind).strip("*?/:")


def too_broad(policy: dict) -> list[str]:
    """What a policy document allows beyond one job on named resources."""
    out = []
    for st in _list((policy or {}).get("Statement")):
        if st.get("Effect") != "Allow":
            continue
        if "NotAction" in st or "NotResource" in st:
            out.append("Allow with NotAction or NotResource")
            continue
        keys = [k.lower() for test in (st.get("Condition") or {}).values() for k in test]
        narrowed = any(k.startswith(NARROWS) for k in keys)
        everything = any(_every_resource(r) for r in _list(st.get("Resource"))) and not narrowed
        for action in _list(st.get("Action")):
            a = action.lower()
            if a.split(":")[-1].strip("*") == "":
                out.append(action)
            elif everything and not a.startswith(PLUMBING):
                out.append(f"{action} on every resource")
    return out


def read_tool_roles(client, project: str) -> dict:
    """{role name: [what is too broad]} for this project's tool and agent roles."""
    iam = client("iam")
    roles = {}
    for role in pages(iam, "list_roles", "Roles"):
        name = role["RoleName"]
        low = name.lower()
        if not low.startswith(project.lower()) or not ("tool" in low or "agent" in low):
            continue
        docs = [ask(iam.get_role_policy, RoleName=name, PolicyName=p)["PolicyDocument"]
                for p in pages(iam, "list_role_policies", "PolicyNames", RoleName=name)]
        for att in pages(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name):
            arn = att["PolicyArn"]
            version = ask(iam.get_policy, PolicyArn=arn)["Policy"]["DefaultVersionId"]
            docs.append(ask(iam.get_policy_version, PolicyArn=arn,
                            VersionId=version)["PolicyVersion"]["Document"])
        broad = [b for d in docs for b in too_broad(d)]
        for st in _list((role.get("AssumeRolePolicyDocument") or {}).get("Statement")):
            who = st.get("Principal")
            anyone = who == "*" or (isinstance(who, dict) and "*" in _list(who.get("AWS")))
            if st.get("Effect") == "Allow" and anyone and not st.get("Condition"):
                broad.append("anyone in AWS may assume it")
        roles[name] = sorted(set(broad))
    return roles


def judge_tool_roles(client, project: str):
    """(True/False/None, evidence) for per-tool least privilege."""
    roles = read_tool_roles(client, project)
    bad = {n: b for n, b in roles.items() if b}
    if bad:
        return False, "; ".join(f"{n} is too broad ({', '.join(b)})" for n, b in sorted(bad.items()))
    if not roles:
        return None, f"no IAM role starts with {project} and has tool or agent in its name"
    return True, f"{len(roles)} scoped role(s): " + ", ".join(sorted(roles))


def _open(cidr: str) -> bool:
    """0.0.0.0/0 and ::/0, and the halves people split them into."""
    net = ipaddress.ip_network(cidr, strict=False)
    return net.prefixlen < (8 if net.version == 4 else 16)


def judge_egress(client, project: str, vpc_id: str):
    """(True/False, evidence): can anything in the stack's VPC, or a tool, reach out?"""
    ec2 = client("ec2")
    where = [{"Name": "vpc-id", "Values": [vpc_id]}]
    ways = []
    # An interface endpoint answers calls and never starts one, so its network
    # interfaces are not a way out whatever group they are in.
    answers = {eni for v in pages(ec2, "describe_vpc_endpoints", "VpcEndpoints", Filters=where)
               for eni in v.get("NetworkInterfaceIds", [])}
    for sg in pages(ec2, "describe_security_groups", "SecurityGroups", Filters=where):
        wide = sorted({c for p in sg.get("IpPermissionsEgress", [])
                       for c in [r["CidrIp"] for r in p.get("IpRanges", [])]
                       + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])] if _open(c)})
        # AWS gives every VPC a default group that allows all egress and can't be
        # deleted. It only matters once something uses it.
        if wide and sg["GroupName"] == "default" and answers.issuperset(
                n["NetworkInterfaceId"] for n in pages(
                    ec2, "describe_network_interfaces", "NetworkInterfaces",
                    Filters=[{"Name": "group-id", "Values": [sg["GroupId"]]}])):
            continue
        if wide:
            ways.append(f"{sg['GroupName']} ({sg['GroupId']}) allows egress to {', '.join(wide)}")
    for nat in pages(ec2, "describe_nat_gateways", "NatGateways", Filter=where):
        if nat.get("State") in ("available", "pending"):
            ways.append(f"NAT gateway {nat['NatGatewayId']} is up")
    tools = read_tool_roles(client, project)
    for fn in pages(client("lambda"), "list_functions", "Functions"):
        if fn.get("Role", "").split("/")[-1] in tools and not (fn.get("VpcConfig") or {}).get("VpcId"):
            ways.append(f"function {fn['FunctionName']} runs outside your VPC, with open internet")
    if ways:
        return False, "; ".join(ways)
    return True, f"no open egress rule, NAT gateway or tool outside {vpc_id}"


# ---------------------------------------------------------------------------
# REPORTING (shared by the three scanners)
# ---------------------------------------------------------------------------
def snapshot(judged: dict, notes=()) -> dict:
    """{field: (state, where, evidence)} -> the flat snapshot run_checks() judges.

    state is True (wired), False (a gap) or None (could not be read). "read:<field>"
    is what the browser cards use to show UNTESTED instead of green.
    """
    snap = {k: v[0] for k, v in judged.items()}
    snap.update({f"read:{k}": v[0] is not None for k, v in judged.items()})
    snap["evidence"] = {k: v[1:] for k, v in judged.items()}
    snap["notes"] = list(notes)
    return snap


def finish(gaps: list, snap: dict, checks, fields: dict, pass_line: str) -> int:
    """Print the verdict and what it rests on. Exit 0 clean, 1 gaps, 2 incomplete."""
    unread = [key for key, *_ in checks if snap.get(fields[key], False) is None]
    if gaps:
        print(f"NAKED. {len(gaps)} gap(s):\n")
        for g in gaps:
            print(f"  [{g['severity']:<6}] {g['check']:<18} {g['message']}")
        print("\nFix it in Terraform: terraform apply. A gap that stays was made outside your code.")
        print("python3 ../tools/drift.py names it and brings it back in.")
    elif unread:
        print(f"INCOMPLETE. {len(unread)} of {len(checks)} controls could not be checked. "
              "This is not a PASS.")
    else:
        print(pass_line)
    print("\nWhat this rests on (AWS = read from your account, "
          "LAB = your Terraform flag, read from a local file and not from AWS, plus "
          "this module's own attacks. Your own app is not tested by this scan):")
    for key, *_ in checks:
        where, text = snap.get("evidence", {}).get(fields[key], ("-", "no evidence recorded"))
        state = {True: "ok", False: "GAP", None: "NOT CHECKED"}[snap.get(fields[key], False)]
        print(f"  {key:<18} {where:<4} {state:<12} {text}")
    for note in snap.get("notes", []):
        print(f"\nNOTE: {note}")
    return 1 if gaps else 2 if unread else 0


# ---------------------------------------------------------------------------
# HARDENING (shared by the three fixers)
# ---------------------------------------------------------------------------
def flags_in(tfvars: str) -> dict:
    """The true/false flags a .tfvars file sets."""
    out = {}
    with open(tfvars, encoding="utf-8") as f:
        for line in f:
            name, sep, value = line.split("#")[0].partition("=")
            if sep and value.strip() in ("true", "false"):
                out[name.strip()] = value.strip() == "true"
    return out


def apply_hardened(path: str, foundation: str, flags, project: str, region: str,
                   yes: bool = False) -> int:
    """Run `terraform apply -var-file=hardened.tfvars` on the stack that is up.

    Terraform stays the only thing that changes the stack, so terraform destroy
    still removes all of it. Nothing here writes the posture file.
    """
    before, why = read_posture(path, foundation, flags, project, region)
    if before:
        try:
            confirm_stack(connect(region), before)
        except NotRead as exc:
            before, why = None, f"{exc}."
    if not before:
        print(f"NOTHING CHANGED. {why}")
        return 2
    terraform = shutil.which("terraform")
    if not terraform:
        print("NOTHING CHANGED. terraform is not on your PATH.")
        return 2
    cmd = [terraform, f"-chdir={foundation}", "apply", "-var-file=hardened.tfvars"]
    # The names this stack was deployed with. Without them Terraform would plan
    # to replace a stack that uses anything but the defaults.
    keep = ("project", "environment", "region", "api_resource_arn")
    cmd += [f"-var={k}={before[k]}" for k in keep if before.get(k)]
    cmd += ["-auto-approve"] if yes else []
    print("Running: terraform " + " ".join(cmd[1:]), flush=True)
    code = subprocess.run(cmd).returncode
    after, why = read_posture(path, foundation, flags, project, region)
    if code or not after:
        print(f"\nNOT HARDENED. Terraform stopped with exit code {code}. Read its message above. "
              "Some changes may have been made, so scan before you trust the stack.")
        return 2
    changed = [k for k in flags if after[k] and not before[k]]
    print("\nhardened: turned on " + ", ".join(changed) if changed
          else "\nhardened: every flag was already on")
    return 0
