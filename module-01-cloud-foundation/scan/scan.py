#!/usr/bin/env python3
"""
hwz-scan :: the secure script that proves your foundation is insecure.

How the course uses it:
  1. You deploy the WEAK stack.
  2. You run this scanner. It reads the LIVE account and fails loudly.
     Every FAIL is a real hole you can see in the console.
  3. You harden the stack.
  4. You run this scanner again. The findings clear.

The scanner separates AWS reading from the checks on purpose. collect_live()
turns your account into a plain snapshot dict. run_checks() judges the snapshot.
That means you can test the checks with no AWS at all: `python scan.py --selftest`
runs them against a known-insecure and known-secure fixture and proves the logic.

Only resources tagged Project=<project> are scanned, so the scanner never
touches anything but your lab.

(C) 2026 Vigilantia Technologies INC. All rights reserved.
"""
import argparse, contextlib, fnmatch, io, ipaddress, json, sys, os

SEV = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


# ---------------------------------------------------------------------------
# CHECKS  (pure functions over a snapshot dict; no AWS in here)
# ---------------------------------------------------------------------------
def off(item, key):
    """True if a control is off. None means AWS would not say: that is listed as
    NOT READ and blocks a PASS, but it is not reported as a hole."""
    return item.get(key, False) is False


def check_s3(snap):
    f = []
    for b in snap.get("s3_buckets", []):
        name = b["name"]
        if off(b, "default_encryption"):
            f.append(("HIGH", "s3", name,
                      "No default encryption. Objects stored in the clear."))
        if off(b, "block_public_access"):
            f.append(("HIGH", "s3", name,
                      "No Block Public Access. Bucket can be exposed to the internet."))
        if off(b, "tls_only_policy"):
            f.append(("MEDIUM", "s3", name,
                      "No TLS-only bucket policy. Plaintext requests accepted."))
        if off(b, "versioning"):
            f.append(("LOW", "s3", name,
                      "Versioning off. No recovery from overwrite or delete."))
    return f


def is_world(cidr):
    """True for 0.0.0.0/0 and ::/0, and for the big halves people split them into
    (0.0.0.0/1 plus 128.0.0.0/1 is the whole internet too)."""
    try:
        net = ipaddress.ip_network(cidr or "", strict=False)
    except ValueError:
        return False
    return net.prefixlen < (8 if net.version == 4 else 16)


def check_security_groups(snap):
    f = []
    for sg in snap.get("security_groups", []):
        for rule in sg.get("ingress", []):
            if is_world(rule.get("cidr")):
                f.append(("HIGH", "sg", sg["id"],
                          f"Ingress on port {rule.get('port')} open to {rule['cidr']}."))
    return f


def check_vpc_flow_logs(snap):
    f = []
    for v in snap.get("vpcs", []):
        if off(v, "flow_logs"):
            f.append(("MEDIUM", "vpc", v["id"], v.get("flow_logs_problem") or
                      "No VPC flow logs. You cannot investigate traffic you never recorded."))
    return f


def check_iam(snap):
    f = []
    for r in snap.get("iam_roles", []):
        if r.get("has_wildcard_allow"):
            f.append(("HIGH", "iam", r["name"],
                      "Role policy allows wildcard or service-wide actions (s3:*, kms:*)."
                      + (" From attached: " + ", ".join(r["attached_wildcards"]) + "."
                         if r.get("attached_wildcards") else "")))
        if off(r, "has_destructive_deny"):
            f.append(("MEDIUM", "iam", r["name"],
                      "No explicit deny on destructive actions "
                      "(delete bucket, stop trail, delete key)."))
    return f


def as_list(v):
    """AWS lets a policy write one item where a list could go."""
    return v if isinstance(v, list) else [] if v is None else [v]


def has_wildcard_allow(policy_doc):
    """True if any statement Allows "*" or a service-wide action like s3:*.

    This rule lives here, in the scanner, and fix.py imports it. It must not be
    written twice. fix.py has to rewrite exactly the policies this rule flags,
    so if the two ever drift the fix starts missing policies the scan still
    reports, and the student gets a FAIL they cannot clear by running the fix.
    That is not a hypothetical: it is the bug this function was added to close.
    """
    for st in as_list(policy_doc.get("Statement")):
        if st.get("Effect") != "Allow":
            continue
        # Allow plus NotAction grants everything except the actions it names.
        actions = as_list(st.get("Action"))
        if "NotAction" in st or any(a == "*" or a.endswith(":*") for a in actions):
            return True
    return False


# What the deny has to stop: erase the data, blind the trail, kill the key.
DESTRUCTIVE = ("s3:DeleteBucket", "cloudtrail:StopLogging", "kms:ScheduleKeyDeletion")


def denied_actions(policy_doc):
    """Which of DESTRUCTIVE this policy denies everywhere, with no condition.
    A Deny on something else is not this control."""
    acts = [a for st in as_list(policy_doc.get("Statement"))
            if st.get("Effect") == "Deny" and not st.get("Condition")
            and "*" in as_list(st.get("Resource")) for a in as_list(st.get("Action"))]
    return {d for d in DESTRUCTIVE for a in acts if fnmatch.fnmatch(d.lower(), a.lower())}


def denies_plaintext(policy_doc, bucket):
    """True if the bucket policy denies every request that is not over TLS.

    The words aws:SecureTransport somewhere in a policy prove nothing. It has to
    be a Deny, on everyone, for every action, on the bucket's objects."""
    for st in as_list(policy_doc.get("Statement")):
        everyone = st.get("Principal") in ("*", {"AWS": "*"}, {"AWS": ["*"]})
        if st.get("Effect") != "Deny" or not everyone:
            continue
        tests = {k.lower(): as_list(v) for op, keys in (st.get("Condition") or {}).items()
                 if op.lower().startswith("bool") for k, v in keys.items()}
        if (len(st.get("Condition") or {}) == 1 and set(tests) == {"aws:securetransport"}
                and str(tests["aws:securetransport"][0]).lower() == "false"
                and {"*", "s3:*"} & set(as_list(st.get("Action")))
                and {"*", f"arn:aws:s3:::{bucket}/*", f"arn:aws:s3:::{bucket}*"}
                & set(as_list(st.get("Resource")))):
            return True
    return False


def check_kms(snap):
    f = []
    for k in snap.get("kms_keys", []):
        if off(k, "rotation"):
            f.append(("MEDIUM", "kms", k["id"], "Key rotation disabled."))
    return f


S3_OBJECTS = "AWS::S3::Object"


def s3_data_events(resp, buckets=()):
    """How much S3 object activity a trail records: "all", "some" or "none".

    resp is the answer from get_event_selectors(). AWS keeps this setting in
    one of two lists, and a trail only ever uses one of them:
      EventSelectors          basic. What this lab's Terraform writes.
      AdvancedEventSelectors  advanced. Written outside this lab's code: drift.
    Read one list only and a correct trail keeps failing the scan.

    "all" means every read and every write on each bucket in buckets.
    fix.py imports this rule for the same reason it imports the one above.
    """
    both, found = {"read", "write"}, False
    seen = {f"arn:aws:s3:::{b}/": set() for b in (buckets or ["any-bucket"])}

    def record(prefixes, kinds):
        for arn in seen:
            if any(arn.startswith(p) for p in prefixes):
                seen[arn] |= kinds

    for sel in resp.get("EventSelectors") or []:
        kinds = {"ReadOnly": {"read"}, "WriteOnly": {"write"}}.get(
            sel.get("ReadWriteType"), both)
        for res in sel.get("DataResources") or []:
            if res.get("Type") == S3_OBJECTS:
                found = True
                record(res.get("Values") or [], kinds)

    for sel in resp.get("AdvancedEventSelectors") or []:
        rules = {r["Field"]: r for r in sel.get("FieldSelectors") or []}
        if (rules.pop("eventCategory", {}).get("Equals") != ["Data"]
                or rules.pop("resources.type", {}).get("Equals") != [S3_OBJECTS]):
            continue
        found = True
        only = rules.pop("readOnly", {}).get("Equals") or ["true", "false"]
        arns = rules.pop("resources.ARN", {"StartsWith": ["arn:aws:s3"]})
        # Any other rule, or an ARN rule that is not a plain "starts with",
        # leaves some events out. Do not call that full coverage.
        if not rules and not (set(arns) - {"Field", "StartsWith"}):
            record(arns.get("StartsWith") or [],
                   {"read" if v == "true" else "write" for v in only})

    if not found:
        return "none"
    return "all" if all(kinds == both for kinds in seen.values()) else "some"


def check_cloudtrail(snap):
    f = []
    trails = snap.get("cloudtrails", [])
    others = snap.get("other_trails", 0)
    if not trails and any(k == "cloudtrails" for k, _ in snap.get("unread", [])):
        return f          # AWS refused the question. report() says so.
    if not trails and others:
        f.append(("HIGH", "cloudtrail", "-",
                  f"No trail named for this project. {others} other trail(s) exist, "
                  "not checked."))
    elif not trails:
        f.append(("HIGH", "cloudtrail", "-",
                  "No CloudTrail found. The account has no audit record."))
    for t in trails:
        name = t["name"]
        # A trail keeps every setting after StopLogging. Only its status shows it.
        if t.get("logging") is False:
            f.append(("HIGH", "cloudtrail", name,
                      "Trail is switched off. Nothing has been recorded since."))
        elif t.get("delivery_error"):
            f.append(("HIGH", "cloudtrail", name,
                      f"Trail is on but cannot write to its bucket ({t['delivery_error']}). "
                      "No logs are arriving."))
        if not t.get("multi_region"):
            f.append(("MEDIUM", "cloudtrail", name,
                      "Trail is single-region. Activity in other regions is invisible."))
        if not t.get("log_file_validation"):
            f.append(("MEDIUM", "cloudtrail", name,
                      "Log file validation off. Log tampering is undetectable."))
        if off(t, "data_events"):
            f.append(("MEDIUM", "cloudtrail", name,
                      "S3 data events only partly on. Some object reads or writes "
                      "are not recorded." if t.get("data_events_partial") else
                      "No S3 data events. Object reads and writes are not recorded."))
        if not t.get("kms_encrypted"):
            f.append(("LOW", "cloudtrail", name,
                      "Trail logs not encrypted with a customer-managed key."))
    return f


ALL_CHECKS = [check_s3, check_security_groups, check_vpc_flow_logs,
              check_iam, check_kms, check_cloudtrail]


def run_checks(snap):
    findings = []
    for c in ALL_CHECKS:
        findings.extend(c(snap))
    findings.sort(key=lambda x: -SEV[x[0]])
    return findings


# ---------------------------------------------------------------------------
# LIVE COLLECTION  (boto3; only imported when actually scanning an account)
# ---------------------------------------------------------------------------
# How AWS says "this was never set up". Any other error means it was not read.
NOT_SET = {"NoSuchTagSet", "NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration",
           "ServerSideEncryptionConfigurationNotFoundError"}


def collect_live(project, region):
    import boto3
    from botocore.exceptions import ClientError
    tagval = project
    snap = {"s3_buckets": [], "security_groups": [], "vpcs": [],
            "iam_roles": [], "kms_keys": [], "cloudtrails": [], "other_trails": 0,
            "unread": []}

    def ask(service, what, call, missing=False, **kw):
        """One AWS call. Not set up returns `missing`. A refusal returns None and
        is written down, because a denied read must never look like a clean one."""
        try:
            return call(**kw)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in NOT_SET:
                return missing
            snap["unread"].append([service, f"{what}: {code}"])
            return None

    def pages(service, client, op, key, **kw):
        """Every item, not only the first page AWS returns."""
        return ask(service, op, lambda: [x for page in client.get_paginator(op).paginate(**kw)
                                         for x in page.get(key) or []]) or []

    s3 = boto3.client("s3", region_name=region)
    for b in (ask("s3_buckets", "list buckets", s3.list_buckets) or {}).get("Buckets", []):
        name = b["Name"]

        def get(call, judge, what):
            got = ask("s3_buckets", f"{name} {what}", call, Bucket=name)
            return got if got in (None, False) else judge(got)

        # scope to lab buckets by tag
        tags = get(s3.get_bucket_tagging,
                   lambda r: {t["Key"]: t["Value"] for t in r["TagSet"]}, "tags") or {}
        if tags.get("Project") != tagval:
            continue
        snap["s3_buckets"].append({
            "name": name,
            "default_encryption": get(s3.get_bucket_encryption, lambda r: True, "encryption"),
            "block_public_access": get(
                s3.get_public_access_block,
                lambda r: all(r["PublicAccessBlockConfiguration"].values()),
                "public access block"),
            "tls_only_policy": get(
                s3.get_bucket_policy,
                lambda r: denies_plaintext(json.loads(r["Policy"]), name), "policy"),
            "versioning": get(s3.get_bucket_versioning,
                              lambda r: r.get("Status") == "Enabled", "versioning")})

    ec2 = boto3.client("ec2", region_name=region)
    flt = [{"Name": "tag:Project", "Values": [tagval]}]
    for v in pages("vpcs", ec2, "describe_vpcs", "Vpcs", Filters=flt):
        had = len(snap["unread"])
        logs = pages("vpcs", ec2, "describe_flow_logs", "FlowLogs",
                     Filters=[{"Name": "resource-id", "Values": [v["VpcId"]]}])
        good = [x for x in logs if x.get("DeliverLogsStatus") != "FAILED"]
        full = [x for x in good if x.get("TrafficType", "ALL") == "ALL"]
        asked = len(snap["unread"]) == had
        vpc = {"id": v["VpcId"], "flow_logs": bool(full) or (False if asked else None)}
        if logs and not full:
            why = logs[0].get("DeliverLogsErrorMessage", "no reason given")
            vpc["flow_logs_problem"] = (
                f"The flow log only records {good[0]['TrafficType']} traffic. Record ALL."
                if good else f"The flow log is failing to deliver ({why}).")
        snap["vpcs"].append(vpc)

    # Tagged groups, plus every group inside the lab's own VPCs. A group
    # made outside Terraform carries no tag, and it still opens your lab.
    groups = {g["GroupId"]: g for g in pages(
        "security_groups", ec2, "describe_security_groups", "SecurityGroups", Filters=flt)}
    if snap["vpcs"]:
        groups.update({g["GroupId"]: g for g in pages(
            "security_groups", ec2, "describe_security_groups", "SecurityGroups",
            Filters=[{"Name": "vpc-id", "Values": [v["id"] for v in snap["vpcs"]]}])})
    for sg in groups.values():
        ingress = []
        for p in sg.get("IpPermissions", []):
            lo, hi = p.get("FromPort"), p.get("ToPort")
            port = lo if lo == hi else f"{lo} to {hi}"
            if p.get("IpProtocol") == "-1":
                port = "all"
            for cidr in [r["CidrIp"] for r in p.get("IpRanges", [])] + \
                    [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])]:
                ingress.append({"port": port, "cidr": cidr, "protocol": p.get("IpProtocol"),
                                "from": lo, "to": hi})
        snap["security_groups"].append({"id": sg["GroupId"], "ingress": ingress})

    iam = boto3.client("iam", region_name=region)
    for r in pages("iam_roles", iam, "list_roles", "Roles"):
        name = r["RoleName"]
        if not name.startswith(project):
            continue
        had, docs = len(snap["unread"]), []
        for pn in pages("iam_roles", iam, "list_role_policies", "PolicyNames", RoleName=name):
            got = ask("iam_roles", f"{name} {pn}", iam.get_role_policy,
                      RoleName=name, PolicyName=pn)
            docs.append(("", got["PolicyDocument"] if got else {}))
        # Terraform never reports a policy attached outside your code, so this
        # has to. A wildcard arriving that way is the same wildcard.
        for att in pages("iam_roles", iam, "list_attached_role_policies", "AttachedPolicies",
                         RoleName=name):
            arn = att["PolicyArn"]
            pol = ask("iam_roles", att["PolicyName"], iam.get_policy, PolicyArn=arn)
            ver = pol and ask("iam_roles", att["PolicyName"], iam.get_policy_version,
                              PolicyArn=arn, VersionId=pol["Policy"]["DefaultVersionId"])
            docs.append((att["PolicyName"], ver["PolicyVersion"]["Document"] if ver else {}))
        denied = set().union(*(denied_actions(d) for _, d in docs)) if docs else set()
        has_deny = denied == set(DESTRUCTIVE)
        snap["iam_roles"].append({
            "name": name,
            "has_wildcard_allow": any(has_wildcard_allow(d) for _, d in docs),
            "attached_wildcards": [n for n, d in docs if n and has_wildcard_allow(d)],
            "has_destructive_deny":
                has_deny or (False if len(snap["unread"]) == had else None)})

    kms = boto3.client("kms", region_name=region)
    for k in pages("kms_keys", kms, "list_keys", "Keys"):
        kid = k["KeyId"]
        got = ask("kms_keys", f"key {kid}", kms.describe_key, KeyId=kid)
        meta = got["KeyMetadata"] if got else {}
        if meta.get("KeyManager") != "CUSTOMER":
            continue
        # A key scheduled for deletion is on its way out, not a live control.
        # After a teardown-and-redeploy the old key lingers in PendingDeletion
        # for its recovery window, still tagged; flagging its rotation is
        # noise about a key that no longer protects anything. Skip it.
        if meta.get("KeyState") in ("PendingDeletion", "PendingReplicaDeletion"):
            continue
        # Scope to this lab's own keys by tag, exactly like the S3, EC2 and VPC
        # collectors above. Without this the scanner reaches OUT of your lab and
        # flags every unrelated customer-managed key in the account.
        tags = {t["TagKey"]: t["TagValue"]
                for t in pages("kms_keys", kms, "list_resource_tags", "Tags", KeyId=kid)}
        if tags.get("Project") != tagval:
            continue
        # AWS rotates symmetric encryption keys it made itself, and no others.
        # Asking a signing key for rotation is a finding nobody could clear.
        if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT" \
                or meta.get("Origin", "AWS_KMS") != "AWS_KMS":
            snap["kms_keys"].append({"id": kid, "rotation": None})
            continue
        rot = ask("kms_keys", f"key {kid} rotation", kms.get_key_rotation_status, KeyId=kid)
        snap["kms_keys"].append(
            {"id": kid, "rotation": rot and rot.get("KeyRotationEnabled", False)})

    ct = boto3.client("cloudtrail", region_name=region)
    trails = ask("cloudtrails", "list trails", ct.describe_trails)
    for t in (trails or {}).get("trailList", []):
        if project not in t.get("Name", ""):
            snap["other_trails"] += 1
            continue
        # The trail's own log bucket is left out: a trail does not have to
        # record its own deliveries.
        buckets = [b["name"] for b in snap["s3_buckets"]
                   if b["name"] != t.get("S3BucketName")]
        # A multi-region trail shows up everywhere and answers fully at home.
        home = boto3.client("cloudtrail", region_name=t.get("HomeRegion", region))
        got = ask("cloudtrails", f"{t['Name']} event selectors", home.get_event_selectors,
                  TrailName=t["TrailARN"])
        level = s3_data_events(got, buckets) if got else None
        status = ask("cloudtrails", f"{t['Name']} status", home.get_trail_status,
                     Name=t["TrailARN"]) or {}
        snap["cloudtrails"].append({
            "name": t["Name"],
            "home_region": t.get("HomeRegion", region),
            "logging": status.get("IsLogging"),
            "delivery_error": status.get("LatestDeliveryError"),
            "multi_region": t.get("IsMultiRegionTrail", False),
            "log_file_validation": t.get("LogFileValidationEnabled", False),
            "data_events": level and level == "all",
            "data_events_partial": level == "some",
            "kms_encrypted": bool(t.get("KmsKeyId")),
        })
    return snap


# ---------------------------------------------------------------------------
# REPORT + CLI
# ---------------------------------------------------------------------------
SERVICES = [("s3_buckets", "S3 buckets"), ("security_groups", "security groups"),
            ("vpcs", "VPCs"), ("iam_roles", "IAM roles"), ("kms_keys", "KMS keys"),
            ("cloudtrails", "trails")]


def not_checked(snap):
    """Services with nothing in this project to judge. A missing trail is not
    listed here because check_cloudtrail already reports it as a finding."""
    return [n for k, n in SERVICES if not snap.get(k) and k != "cloudtrails"]


def report(findings, snap):
    # A check with nothing to read finds nothing wrong. That is not the same as
    # a hardened service, so say what was read and never print PASS over a gap.
    print("Checked: " + ", ".join(f"{n} {len(snap.get(k, []))}" for k, n in SERVICES))
    missing = not_checked(snap)
    unread = snap.get("unread", [])
    if unread:
        print("NOT READ, AWS refused these calls:")
        for _, what in unread[:12]:
            print("  " + what)
        if len(unread) > 12:
            print(f"  and {len(unread) - 12} more")
    if missing:
        print("NOT CHECKED, none found for this project: " + ", ".join(missing))
        print("Deploy the lab stack first, or check --project and --region. This scan reads")
        print("what is tagged Project=<project>, plus roles and trails named with it.")
    print()
    if not findings and (missing or unread):
        print("INCOMPLETE. Nothing wrong in what was read, but this is not a PASS.")
        return 2
    if not findings:
        print("PASS. No findings. This foundation is hardened.")
        return 0
    print(f"FAIL. {len(findings)} finding(s):\n")
    for sev, svc, res, msg in findings:
        print(f"  [{sev:6}] {svc:11} {res:22} {msg}")
    highs = sum(1 for f in findings if f[0] == "HIGH")
    print(f"\n{highs} HIGH severity. Fix these first. Then re-run this scanner.")
    print("Fix it in Terraform: terraform apply. A finding that stays was made outside your")
    print("code. python3 ../tools/drift.py names it and brings it back in.")
    return 1


def _selector(**rules):
    return {"FieldSelectors": [{"Field": k.replace("_", "."), **v} for k, v in rules.items()]}


def _selftest_trails():
    """Both trail formats, and an account where most services are empty."""
    data = dict(eventCategory={"Equals": ["Data"]}, resources_type={"Equals": [S3_OBJECTS]})
    mgmt = _selector(eventCategory={"Equals": ["Management"]})

    fn = "AWS::Lambda::Function"

    def basic(kind, arn, rtype=S3_OBJECTS):
        return {"EventSelectors": [{"ReadWriteType": kind, "DataResources": [
            {"Type": rtype, "Values": [arn]}]}]}

    def adv(*selectors):
        return {"AdvancedEventSelectors": [mgmt, *selectors]}

    reads, writes = {"Equals": ["true"]}, {"Equals": ["false"]}
    lab = {"StartsWith": ["arn:aws:s3:::lab/"]}
    cases = [
        ("basic, all buckets", "all", basic("All", "arn:aws:s3")),
        ("basic, lab bucket", "all", basic("All", "arn:aws:s3:::lab/")),
        ("basic, another bucket", "some", basic("All", "arn:aws:s3:::other/")),
        ("basic, reads only", "some", basic("ReadOnly", "arn:aws:s3")),
        ("basic, Lambda only", "none", basic("All", "arn:aws:lambda", fn)),
        ("basic, management only", "none", {"EventSelectors": [{"ReadWriteType": "All"}]}),
        ("advanced, all buckets", "all", adv(_selector(**data))),
        ("advanced, lab bucket", "all", adv(_selector(**data, resources_ARN=lab))),
        ("advanced, reads plus writes", "all", adv(_selector(**data, readOnly=reads),
                                                   _selector(**data, readOnly=writes))),
        ("advanced, reads only", "some", adv(_selector(**data, readOnly=reads))),
        ("advanced, one event name", "some",
         adv(_selector(**data, eventName={"Equals": ["GetObject"]}))),
        ("advanced, management only", "none", adv()),
        ("nothing set", "none", {}),
    ]
    bad = [n for n, want, resp in cases if s3_data_events(resp, ["lab"]) != want]

    # One perfect trail and nothing else is not a hardened foundation.
    trail = {"name": "hwz-trail", "multi_region": True, "log_file_validation": True,
             "data_events": True, "kms_encrypted": True}
    for name, want, snap in [("only a trail", 2, {"cloudtrails": [trail]}),
                             ("empty account", 1, {}),
                             ("trail with another name", 1, {"other_trails": 1})]:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = report(run_checks(snap), snap)
        if code != want or "PASS. No findings" in out.getvalue():
            bad.append(name)
    print(f"selftest: trail formats and empty services -> {len(cases) + 3 - len(bad)} "
          f"of {len(cases) + 3} right")
    for n in bad:
        print("  ! wrong answer for:", n)
    return not bad


def selftest():
    here = os.path.dirname(__file__)
    ok = _selftest_trails()
    with open(os.path.join(here, "fixtures", "insecure.json")) as fh:
        ins = run_checks(json.load(fh))
    with open(os.path.join(here, "fixtures", "secure.json")) as fh:
        sec = run_checks(json.load(fh))
    print(f"selftest: insecure fixture -> {len(ins)} findings (expected > 0)")
    print(f"selftest: secure   fixture -> {len(sec)} findings (expected 0)")
    if len(ins) == 0:
        print("  ! insecure fixture produced no findings, checks are broken"); ok = False
    if len(sec) != 0:
        print("  ! secure fixture produced findings, checks are too strict:"); ok = False
        for x in sec: print("     ", x)
    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(
        description="hwz-scan: prove the foundation insecure, then prove it hardened")
    ap.add_argument("--project", default="hwz",
                    help="Project tag / name prefix to scope the scan")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--snapshot", help="Scan a saved snapshot JSON instead of live AWS")
    ap.add_argument("--selftest", action="store_true",
                    help="Run checks against fixtures, no AWS")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if a.snapshot:
        with open(a.snapshot) as fh:
            snap = json.load(fh)
    else:
        try:
            snap = collect_live(a.project, a.region)
        except Exception as exc:      # no credentials, expired login, no such region
            print(f"INCOMPLETE. AWS could not be read: {type(exc).__name__}: {exc}")
            print("Sign in, then check with: aws sts get-caller-identity")
            sys.exit(2)
    sys.exit(report(run_checks(snap), snap))


if __name__ == "__main__":
    main()
