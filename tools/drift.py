#!/usr/bin/env python3
"""
drift.py :: does AWS still match your Terraform?

The scanner answers "is this secure?". This answers "is this what the code says?".
You need both. A change nobody wrote down is drift, even when it looks harmless.

    cd ~/hwz-cloud-foundation/module-01-cloud-foundation
    python3 ../tools/drift.py                 # any module with a foundation folder
    python3 ../tools/drift.py --adopt         # write the import blocks for what it found

It looks in two places, because one is not enough:

  1. terraform plan. Terraform compares everything it built with AWS. It sees a
     setting somebody changed or a resource somebody deleted.
  2. Inside what Terraform built. Terraform never looks for things it did not
     make. Attach AdministratorAccess to a lab role by hand and terraform plan
     says "No changes". So this asks AWS for the policies on every role in your
     state, and for the security groups, instances and flow logs in its VPC, and
     lists each one your state does not know.

Exit codes: 0 IN SYNC, 1 DRIFT, 2 INCOMPLETE (something could not be read).

It changes nothing in AWS. --adopt writes one file, foundation/adopt.tf, for you
to read, plan and apply like any other change.

(C) 2026 Vigilantia Technologies INC. All rights reserved.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

ADOPT = "adopt.tf"
MISSING = "is in your code but not in your state"
# What makes two things of one type the same thing, so a stray can be matched to
# the block in your code that describes it.
KEY = {"aws_iam_role_policy_attachment": ("role", "policy_arn"), "aws_iam_role_policy": ("role", "name"),
       "aws_security_group": ("vpc_id", "name"), "aws_instance": ("subnet_id", "ami"),
       "aws_flow_log": ("vpc_id", "traffic_type", "log_destination"),
       "aws_cloudwatch_log_metric_filter": ("log_group_name", "name")}


class CantTell(Exception):
    """Not an answer about drift. It ends as INCOMPLETE, never as IN SYNC."""


# --- 1. what terraform says ---------------------------------------------------
def terraform(tf, folder, *args):
    try:
        x = subprocess.run([tf, f"-chdir={folder}", *args], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    except OSError:
        raise CantTell("terraform was not found. Install it, or open a new terminal so PATH is read again.")
    return x.returncode, x.stdout, x.stderr


def last_error(text):
    lines = [re.sub(r"^[\s│╷╵|]+", "", x) for x in text.splitlines()]
    return next((x for x in lines if x.startswith("Error:")), "terraform stopped without saying why")


def plan_changes(tf, folder, var_file):
    """Every change terraform would make now: (address, what it means, planned values)."""
    tmp = tempfile.mkdtemp()          # a saved plan holds secrets, so it never lands in the repo
    try:
        out = os.path.join(tmp, "p")
        code, _, err = terraform(tf, folder, "plan", "-no-color", "-input=false", "-lock=false",
                                 "-detailed-exitcode", f"-var-file={var_file}", f"-out={out}")
        if code not in (0, 2):
            raise CantTell("terraform plan failed. " + last_error(err))
        code, js, err = terraform(tf, folder, "show", "-json", out)
        if code:
            raise CantTell("terraform show failed. " + last_error(err))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    word = {("create",): MISSING, ("update",): "has settings your code does not have",
            ("delete",): "is in your state but not in your code"}
    found = []
    for c in json.loads(js).get("resource_changes", []):
        act = tuple(c["change"]["actions"])
        if c.get("mode") == "data" or act in (("no-op",), ("read",)) and not c["change"].get("importing"):
            continue
        found.append((c["address"], "is waiting to be imported" if c["change"].get("importing")
                      else word.get(act, "has to be replaced to match your code"), c["change"].get("after") or {}))
    return found


def state_resources(tf, folder):
    code, js, err = terraform(tf, folder, "show", "-json")
    if code:
        raise CantTell("terraform show failed. " + last_error(err))
    out = []

    def walk(m):
        out.extend((r["type"], r["address"], r["values"]) for r in m.get("resources", []) if r["mode"] == "managed")
        for c in m.get("child_modules", []):
            walk(c)
    walk((json.loads(js).get("values") or {}).get("root_module", {}))
    return out


# --- 2. what terraform cannot see ----------------------------------------------
def strays(state, aws):
    """Things inside what Terraform built that Terraform does not know.

    aws(service) gives a boto3 client. Each stray is a dict: what it is, in words,
    plus the import id and the few lines of Terraform that describe it."""
    ids = {}
    for kind, _, v in state:
        ids.setdefault(kind, []).append(v)
    have = lambda kind, key: {v.get(key) for v in ids.get(kind, [])}
    found = []

    iam = aws("iam") if "aws_iam_role" in ids else None
    known_att = {(v["role"], v["policy_arn"]) for v in ids.get("aws_iam_role_policy_attachment", [])}
    known_inl = {(v["role"], v["name"]) for v in ids.get("aws_iam_role_policy", [])}
    for role in sorted(have("aws_iam_role", "name")):
        try:
            att = [a for p in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role)
                   for a in p["AttachedPolicies"]]
            inl = [n for p in iam.get_paginator("list_role_policies").paginate(RoleName=role) for n in p["PolicyNames"]]
        except iam.exceptions.NoSuchEntityException:
            continue                   # deleted outside Terraform. The plan already says so.
        for a in att:
            if (role, a["PolicyArn"]) not in known_att:
                found.append({"what": f"policy {a['PolicyName']} attached to role {role}",
                              "type": "aws_iam_role_policy_attachment", "id": f"{role}/{a['PolicyArn']}",
                              "body": {"role": role, "policy_arn": a["PolicyArn"]}})
        for n in inl:
            if (role, n) not in known_inl:
                doc = iam.get_role_policy(RoleName=role, PolicyName=n)["PolicyDocument"]
                found.append({"what": f"inline policy {n} on role {role}", "type": "aws_iam_role_policy",
                              "id": f"{role}:{n}", "body": {"role": role, "name": n, "policy": json.dumps(doc)}})

    vpcs = sorted(have("aws_vpc", "id"))
    if vpcs:
        ec2 = aws("ec2")
        pages = lambda call, key, name="vpc-id": [
            x for p in ec2.get_paginator(call).paginate(Filters=[{"Name": name, "Values": vpcs}]) for x in p[key]]
        known = have("aws_security_group", "id") | have("aws_default_security_group", "id")
        for g in pages("describe_security_groups", "SecurityGroups"):
            # AWS makes the default group and GuardDuty makes its own.
            if g["GroupId"] not in known and g["GroupName"] != "default" \
                    and not g["GroupName"].startswith("GuardDutyManaged"):
                found.append({"what": f"security group {g['GroupName']} ({g['GroupId']}) in the lab's VPC",
                              "type": "aws_security_group", "id": g["GroupId"],
                              "body": {"name": g["GroupName"], "description": g["Description"], "vpc_id": g["VpcId"]}})
        for r in pages("describe_instances", "Reservations"):
            for i in r["Instances"]:
                if i["InstanceId"] not in have("aws_instance", "id") and i["State"]["Name"] not in ("terminated", "shutting-down"):
                    found.append({"what": f"instance {i['InstanceId']} in the lab's VPC", "type": "aws_instance",
                                  "id": i["InstanceId"], "body": {"ami": i["ImageId"], "instance_type": i["InstanceType"],
                                                                  "subnet_id": i["SubnetId"]}})
        logs = ec2.describe_flow_logs(Filter=[{"Name": "resource-id", "Values": vpcs}])["FlowLogs"]
        for f in logs:
            if f["FlowLogId"] not in have("aws_flow_log", "id"):
                # AWS gives the group's name, not its ARN, when it was made that way.
                dest = f.get("LogDestination") or next((g["arn"] for g in ids.get("aws_cloudwatch_log_group", [])
                                                        if g["name"] == f.get("LogGroupName")), "")
                body = {"vpc_id": f["ResourceId"], "traffic_type": f["TrafficType"], "log_destination": dest}
                body["log_destination_type"] = f.get("LogDestinationType", "cloud-watch-logs")
                if f.get("DeliverLogsPermissionArn"):
                    body["iam_role_arn"] = f["DeliverLogsPermissionArn"]
                found.append({"what": f"flow log {f['FlowLogId']} ({f['TrafficType']} traffic) on the lab's VPC",
                              "type": "aws_flow_log", "id": f["FlowLogId"], "body": body})

    groups = have("aws_cloudwatch_log_group", "name")
    if ids.get("aws_cloudwatch_log_metric_filter") or groups:
        logs = aws("logs")
        known = {(v["log_group_name"], v["name"]) for v in ids.get("aws_cloudwatch_log_metric_filter", [])}
        for p in logs.get_paginator("describe_metric_filters").paginate():
            for f in p["metricFilters"]:
                g, n = f["logGroupName"], f["filterName"]
                if g in groups and (g, n) not in known:
                    t = f["metricTransformations"][0]
                    found.append({"what": f"metric filter {n} on log group {g}", "type": "aws_cloudwatch_log_metric_filter",
                                  "id": f"{g}:{n}", "body": {"name": n, "log_group_name": g, "pattern": f["filterPattern"]},
                                  "block": ("metric_transformation", {"name": t["metricName"], "namespace": t["metricNamespace"],
                                                                      "value": t["metricValue"]})})
    return found


# --- 3. bring them into the code ------------------------------------------------
def hcl(s):
    """A string as Terraform wants it. JSON quoting, plus no template markers."""
    return json.dumps(s, ensure_ascii=False).replace("${", "$${").replace("%{", "%%{")


def adopt_text(found, planned):
    """Import blocks for every stray. One that your code already describes goes to
    the address your code uses, so nothing is ever tracked twice."""
    waiting = {a: v for a, why, v in planned if why == MISSING}
    out = ["# Written by tools/drift.py --adopt. Read it, then plan and apply it.",
           "# Every block below brings something made outside Terraform into your state."]
    drop = False
    for n, s in enumerate(found, 1):
        home = next((a for a, v in waiting.items() if re.search(rf"(^|\.){s['type']}\.", a)
                     and all(str(v.get(k, "")).removesuffix(":*") == s["body"][k].removesuffix(":*") for k in KEY[s["type"]])), None)
        to = home or f"{s['type']}.adopted_{n}"
        waiting.pop(home, None)
        out += ["", f"# {s['what']}", "import {", f"  to = {to}", f"  id = {hcl(s['id'])}", "}"]
        if not home:
            drop = True
            out += [f'resource "{s["type"]}" "adopted_{n}" {{'] + [f"  {k} = {hcl(v)}" for k, v in s["body"].items()]
            if "block" in s:
                out += [f"  {s['block'][0]} {{"] + [f"    {k} = {hcl(v)}" for k, v in s["block"][1].items()] + ["  }"]
            out += ["}"]
    return "\n".join(out) + "\n", drop


def main():
    ap = argparse.ArgumentParser(description="Does AWS still match your Terraform?")
    ap.add_argument("--foundation", default="foundation", help="the folder you run terraform in (default: foundation)")
    ap.add_argument("--var-file", default="hardened.tfvars", help="the tfvars your lab should match now (default: hardened.tfvars)")
    ap.add_argument("--region", default=None)
    ap.add_argument("--adopt", action="store_true", help="write foundation/adopt.tf for what Terraform does not know")
    ap.add_argument("--selftest", action="store_true", help="check this script with no AWS and no Terraform")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    try:
        return check(a)
    except CantTell as e:
        print(f"\nINCOMPLETE. {e}\nThis is not a yes. Fix that and run it again.")
        return 2


def check(a):
    tf = os.environ.get("HWZ_TERRAFORM", "terraform")
    if not os.path.isdir(a.foundation):
        raise CantTell(f"There is no folder called {a.foundation} here. cd into the module first.")
    if not os.path.isfile(os.path.join(a.foundation, a.var_file)):
        there = sorted(f for f in os.listdir(a.foundation) if f.endswith(".tfvars"))
        raise CantTell(f"There is no {a.var_file} in {a.foundation}." +
                       (f" It has {', '.join(there)}. Add --var-file {there[0]}" if there else ""))
    path = os.path.join(a.foundation, ADOPT)
    state = state_resources(tf, a.foundation)
    if not state:
        raise CantTell("Terraform has nothing deployed from this folder.")
    planned = plan_changes(tf, a.foundation, a.var_file)
    region = a.region or next((v["region"] for _, _, v in state if v.get("region")), None)
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        raise CantTell("boto3 is not installed here. Turn on the module's .venv first.")
    try:
        found = strays(state, lambda s: boto3.client(s, region_name=region))
    except (BotoCoreError, ClientError) as e:
        raise CantTell(f"AWS refused a read. {e}")

    print(f"Compared {len(state)} resources in {a.foundation} with AWS, using {a.var_file}.")
    if planned:
        print("\nTERRAFORM WOULD CHANGE")
        for addr, why, _ in planned:
            print(f"  {addr} {why}")
    if found:
        print("\nNOT IN TERRAFORM")
        for s in found:
            print(f"  {s['what']}")
    if not planned and not found:
        print("\nIN SYNC. AWS matches your Terraform.")
        if os.path.exists(path):
            print(f"{path} did its job. Delete it, then run this once more.")
        return 0
    print(f"\nDRIFT. {len(planned) + len(found)} difference(s).")
    apply = f"terraform -chdir={a.foundation} apply \"-var-file={a.var_file}\""
    if a.adopt and found:
        if os.path.exists(path):
            raise CantTell(f"{path} is already there. Finish it or delete it first.")
        text, drop = adopt_text(found, planned)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"\nWrote {path}. Read it, then:\n  1. {apply}\n  2. delete {path}")
        if drop:
            print(f"  3. {apply}\n     Terraform now owns the strays and the code is gone, so this removes them.\n"
                  "     To keep one, move its resource block into your own code instead.")
        print(f"  {4 if drop else 3}. run this check again. It has to say IN SYNC.")
    elif found:
        print("Terraform can't undo what it doesn't know. Run this again with --adopt to bring it into code.")
    else:
        print(f"Your code is the truth. Put AWS back with:\n  {apply}\n"
              "If the new setting is right, change the code first, have it reviewed, then apply.")
    if planned and a.var_file == "hardened.tfvars" and os.path.isfile(os.path.join(a.foundation, "baseline.tfvars")):
        print("Weak stack still up? Compare with that one: --var-file baseline.tfvars")
    return 1


# --- selftest: no AWS, no Terraform ----------------------------------------------
class _Aws:
    """A tiny account: one role, one VPC."""

    def __init__(self, extra):
        self.extra = extra

    class exceptions:
        class NoSuchEntityException(Exception):
            pass

    def get_paginator(self, call):
        x = self.extra
        data = {"list_attached_role_policies": {"AttachedPolicies": x.get("attached", [])},
                "list_role_policies": {"PolicyNames": ["grant"] + list(x.get("inline", {}))},
                "describe_security_groups": {"SecurityGroups": [
                    {"GroupId": "sg-1", "GroupName": "lab", "Description": "d", "VpcId": "vpc-1"},
                    {"GroupId": "sg-0", "GroupName": "default", "Description": "d", "VpcId": "vpc-1"}] + x.get("groups", [])},
                "describe_instances": {"Reservations": []},
                "describe_metric_filters": {"metricFilters": []}}[call]
        return type("P", (), {"paginate": lambda self, **k: [data]})()

    def get_role_policy(self, RoleName, PolicyName):
        return {"PolicyDocument": self.extra["inline"][PolicyName]}

    def describe_flow_logs(self, Filter):
        return {"FlowLogs": self.extra.get("flow", [])}


def selftest():
    state = [("aws_iam_role", "r", {"name": "role"}), ("aws_iam_role_policy", "p", {"role": "role", "name": "grant"}),
             ("aws_vpc", "v", {"id": "vpc-1"}), ("aws_security_group", "g", {"id": "sg-1"})]
    flow = {"FlowLogId": "fl-1", "ResourceId": "vpc-1", "TrafficType": "ALL", "LogDestination": "arn:lg"}
    cases = {
        "nothing added": ({}, 0),
        "admin attached": ({"attached": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:admin"}]}, 1),
        "inline policy added": ({"inline": {"quick-fix": {"Statement": ["${x}"]}}}, 1),
        "security group added": ({"groups": [{"GroupId": "sg-9", "GroupName": "launch-wizard-1", "Description": "d", "VpcId": "vpc-1"}]}, 1),
        "flow log added": ({"flow": [flow]}, 1),
    }
    ok = True
    for name, (extra, want) in cases.items():
        got = strays(state, lambda s, e=extra: _Aws(e))
        good = len(got) == want
        ok &= good
        print(f"selftest: {name} -> {len(got)} found, {'right' if good else 'WRONG'}")
    text, drop = adopt_text(strays(state, lambda s: _Aws({"flow": [flow]})),
                            [("module.vpc.aws_flow_log.this[0]", MISSING,
                              {"vpc_id": "vpc-1", "traffic_type": "ALL", "log_destination": "arn:lg"})])
    good = "to = module.vpc.aws_flow_log.this[0]" in text and not drop and "resource" not in text
    text, drop = adopt_text(strays(state, lambda s: _Aws(cases["inline policy added"][0])), [])
    good &= drop and "$${x}" in text
    ok &= good
    print(f"selftest: import blocks -> {'right' if good else 'WRONG'}")
    print("selftest: PASS" if ok else "selftest: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
