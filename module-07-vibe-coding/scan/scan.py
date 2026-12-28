#!/usr/bin/env python3
"""
scan.py: the pre-deploy gate for Pillar 4 (vibe coding).

WHAT MAKES THIS MODULE DIFFERENT
--------------------------------
Every other module in this course scans an account. This one scans a *plan*,
before anything exists. That is the whole pillar: AI can generate insecure
infrastructure all day, and it never reaches an account, because the gate runs
before `terraform apply` and it cannot be skipped.

WHY IT IMPORTS THE CHAPTER 8 SCANNER INSTEAD OF DEFINING NEW CHECKS
-------------------------------------------------------------------
A wildcard is a wildcard. It does not become a different finding because a
model wrote it instead of a person, and a second set of check functions here
would be a second definition of "secure" that could drift from the one you
already trust. So this file contains no judgements at all. It contains a
TRANSLATOR: Terraform plan JSON in, the Chapter 8 snapshot shape out. The
verdict comes from `module-01-cloud-foundation/scan/scan.py`, unchanged.

That split is also what makes the gate arguable in a code review. When someone
asks why the build went red, the answer is not "our AI linter said so" -- it is
"this is the same control map we have applied since Chapter 8, applied earlier."

USAGE
-----
    python3 scan/scan.py --plan plan.json          # terraform show -json plan.out
    python3 scan/scan.py --snapshot fixtures/ai-generated-insecure.json
    python3 scan/scan.py --selftest                # offline, no AWS, no cost

Exit code 0 = clean, 1 = findings, 2 = INCOMPLETE: something in the plan could not
be read, or there was nothing in it to judge. Anything but 0 fails a CI build.

(c) 2026 Vigilantia Technologies INC. HackWithZach. Education/defense only.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_ROOT = os.path.dirname(HERE)
REPO_ROOT = os.path.dirname(MODULE_ROOT)
CH8_SCANNER = os.path.join(REPO_ROOT, "module-01-cloud-foundation", "scan", "scan.py")


def load_ch8():
    """
    Import the Chapter 8 scanner by path.

    By path, not by `import scan`, because this file is also called scan.py and
    a plain import would find itself. The failure mode there is silent and
    confusing -- the gate would run with zero checks and pass everything -- so
    it is worth the six extra lines to be explicit.
    """
    if not os.path.exists(CH8_SCANNER):
        sys.exit(
            f"Cannot find the Chapter 8 scanner at {CH8_SCANNER}.\n"
            "This module scores generated infrastructure with the SAME checks you\n"
            "built in Chapter 8, so it needs the repo intact around it. Run it\n"
            "from inside a full clone of the course repository."
        )
    spec = importlib.util.spec_from_file_location("hwz_ch8_scan", CH8_SCANNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# TRANSLATOR: terraform plan JSON -> the Chapter 8 snapshot shape
# ---------------------------------------------------------------------------
#
# `terraform show -json plan.out` has two halves and this needs both.
#   planned_values  what each resource will look like, with one hole: a value
#                   AWS has not made up yet (a new bucket's id or ARN) is left
#                   out, and so is every string built from it.
#   configuration   which resource each argument points at. That is how a policy
#                   finds its bucket when the bucket has no id yet.
#
# A missing `aws_s3_bucket_versioning` is not "unknown", it is "off", and it is
# reported. A policy whose text is not in the plan IS unknown. It goes on the
# unread list, and a gate with an unread policy says INCOMPLETE, never PASS.

ENTITY = ("aws_s3_bucket", "aws_iam_role", "aws_iam_policy", "aws_iam_user", "aws_iam_group",
          "aws_kms_key", "aws_security_group", "aws_default_security_group", "aws_vpc")
PARTS = ("aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_public_access_block",
         "aws_s3_bucket_versioning", "aws_s3_bucket_policy", "aws_iam_role_policy",
         "aws_iam_role_policy_attachment", "aws_iam_policy_attachment", "aws_iam_user_policy",
         "aws_iam_group_policy", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment",
         "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_flow_log")
# Nothing to secure in these, so no point telling anyone they were skipped.
PLAIN = ("random_", "null_", "time_", "local_", "terraform_data", "aws_kms_alias",
         "aws_vpc_security_group_egress_rule", "aws_iam_instance_profile", "aws_cloudwatch_log_group")
READABLE = ("Build the ARN from the bucket's name (arn:aws:s3:::your-bucket-name) instead of from "
            "aws_s3_bucket.x.arn, and the plan will show the policy.")


def base(address):
    """aws_s3_bucket.data["a"] -> aws_s3_bucket.data"""
    return re.sub(r"\[[^\]]*\]", "", address)


class Plan:
    """The two halves of a plan, joined."""

    def __init__(self, plan):
        self.resources = list(self._walk(plan.get("planned_values", {}).get("root_module", {})))
        self.unknown = {c["address"]: c.get("change", {}).get("after_unknown") or {}
                        for c in plan.get("resource_changes", [])}
        # Data sources that can only be read during apply sit in resource_changes.
        self.data = {base(c["address"]): c.get("change", {}).get("after") or {}
                     for c in plan.get("resource_changes", []) if c.get("mode") == "data"}
        self.modules = {}
        self._index("", plan.get("configuration", {}).get("root_module", {}))

    def _walk(self, module):
        """Yield every resource in a planned_values module tree, depth first."""
        yield from (r for r in module.get("resources", []) if r.get("mode", "managed") == "managed")
        for child in module.get("child_modules", []):
            yield from self._walk(child)

    def _index(self, path, module):
        self.modules[path] = module
        for name, call in (module.get("module_calls") or {}).items():
            self._index(f"{path}module.{name}.", call.get("module") or {})

    def follow(self, path, refs, depth=0):
        """Every resource address a list of references ends at, through module
        inputs and outputs."""
        found = set()
        for ref in refs if depth < 10 else []:
            p = base(ref).split(".")
            here = self.modules.get(path, {})
            if p[0] == "var" and path:
                parent, call = re.match(r"(.*?)module\.([^.]+)\.$", path).groups()
                expr = self.modules.get(parent, {}).get("module_calls", {}).get(call, {}).get("expressions", {})
                found |= self.follow(parent, (expr.get(p[1]) or {}).get("references", []), depth + 1)
            elif p[0] == "module" and len(p) > 2:
                inner = f"{path}module.{p[1]}."
                out = self.modules.get(inner, {}).get("outputs", {}).get(p[2], {})
                found |= self.follow(inner, out.get("expression", {}).get("references", []), depth + 1)
            elif p[0] == "data" and len(p) > 2:
                found.add(path + ".".join(p[:3]))
            elif len(p) > 1 and any(x["type"] == p[0] and x["name"] == p[1] for x in here.get("resources", [])):
                found.add(path + ".".join(p[:2]))
        return found

    def points_at(self, r, arg):
        """Addresses the argument `arg` of resource r points at."""
        full = base(r["address"])
        path = "".join(re.findall(r"module\.[^.]+\.", full))
        for x in self.modules.get(path, {}).get("resources", []):
            if path + x["address"] == full:
                return self.follow(path, (x.get("expressions", {}).get(arg) or {}).get("references", []))
        return set()

    def is_unknown(self, r, arg):
        return bool(self.unknown.get(r["address"], {}).get(arg))

    def policy(self, r, arg="policy"):
        """(document, complete). None means the plan does not hold the text."""
        text = (r.get("values") or {}).get(arg)
        if text:
            try:
                return (json.loads(text) if isinstance(text, str) else text), True
            except ValueError:
                return None, False
        for addr in self.points_at(r, arg):
            if ".aws_iam_policy_document." in "." + addr.replace("data.", ".", 1) and addr in self.data:
                return from_document(self.data[addr]), False
        return None, False


def from_document(d):
    """An aws_iam_policy_document that waits for apply still shows its effects and
    actions. Only the resources are missing."""
    return {"Statement": [{
        "Effect": s.get("effect") or "Allow", "Action": s.get("actions") or [],
        **({"NotAction": s["not_actions"]} if s.get("not_actions") else {}),
        "Resource": [x for x in s.get("resources") or [] if x],
        **({"Condition": {c["test"]: {c["variable"]: c["values"]} for c in s["condition"]}}
           if s.get("condition") else {})} for s in d.get("statement") or []]}


def plan_to_snapshot(plan, ch8=None):
    """Turn a terraform plan JSON document into a Chapter 8 snapshot."""
    ch8 = ch8 or load_ch8()
    p = Plan(plan)
    items, unread, notes, skipped = {}, [], [], {}

    def label(r, *keys):
        v = r.get("values") or {}
        return next((v[k] for k in keys if v.get(k)), None) or base(r["address"])

    def role(name, deny=False):
        return {"name": name, "has_wildcard_allow": False, "attached_wildcards": [],
                "has_destructive_deny": deny, "denied": set()}

    # 1. The things that get judged, by address.
    for r in p.resources:
        t, v = r.get("type", ""), r.get("values") or {}
        if t == "aws_s3_bucket":
            it = {"name": label(r, "bucket", "bucket_prefix"), "default_encryption": False,
                  "block_public_access": False, "tls_only_policy": False, "versioning": False}
        elif t == "aws_iam_role":
            it = role(label(r, "name", "name_prefix"))
        elif t in ("aws_iam_user", "aws_iam_group", "aws_iam_policy"):
            # The deny is asked of roles only. A wildcard is asked of everybody.
            it = role(f"{t[8:]} {label(r, 'name', 'name_prefix')}", None)
        elif t == "aws_kms_key":
            fixed = v.get("customer_master_key_spec") or "SYMMETRIC_DEFAULT"
            it = {"id": label(r, "description"),   # AWS rotates symmetric keys only
                  "rotation": bool(v.get("enable_key_rotation")) if fixed == "SYMMETRIC_DEFAULT" else None}
        elif t in ("aws_security_group", "aws_default_security_group"):
            it = {"id": label(r, "name", "name_prefix"), "ingress": []}
        elif t == "aws_vpc":
            it = {"id": (v.get("tags") or {}).get("Name") or base(r["address"]), "flow_logs": False}
        else:
            if t not in PARTS and not t.startswith(PLAIN):
                skipped[t] = skipped.get(t, 0) + 1
            continue
        items[r["address"]] = (t, it, v)

    def owners(r, arg, *types):
        """The judged things that argument `arg` of r belongs to."""
        value = (r.get("values") or {}).get(arg)
        if value:
            names = ch8.as_list(value)
            hit = [it for t, it, v in items.values() if t in types and
                   {v.get("bucket"), v.get("name"), v.get("id"), v.get("arn")} & set(names)]
            if hit:
                return hit
        there = p.points_at(r, arg)
        hit = [(a, it) for a, (t, it, _) in items.items() if t in types and base(a) in there]
        # for_each on both sides: data["a"] belongs to data["a"], not to data["b"].
        key = re.findall(r"\[[^\]]*\]", r["address"])
        same = [it for a, it in hit if key and re.findall(r"\[[^\]]*\]", a) == key]
        if not (same or hit) and not value:
            unread.append(["link", f"{r['address']}: the plan does not say which "
                                   f"{types[0]} it belongs to."])
        return same or [it for _, it in hit]

    def judge_policy(r, who, arg="policy", doc=None):
        doc, _ = (doc, True) if doc is not None else p.policy(r, arg)
        if doc is None:
            unread.append(["iam_roles", f"{r['address']}: the policy text is not in the plan. {READABLE}"])
        for it in who:
            if doc is None:
                it["unread"] = True
                continue
            it["has_wildcard_allow"] |= ch8.has_wildcard_allow(doc)
            it["denied"] |= ch8.denied_actions(doc)

    def attach(r, who, arns):
        for arn in arns:
            name = arn.rsplit("/", 1)[-1]
            if ":iam::aws:policy/" not in arn:
                notes.append(f"policy {name}, attached in {r['address']}, lives outside this plan")
            elif name.endswith("FullAccess") or name in ("AdministratorAccess", "PowerUserAccess"):
                for it in who:
                    it["has_wildcard_allow"] = True
                    it["attached_wildcards"].append(name)
            else:
                notes.append(f"AWS managed policy {name}, attached in {r['address']}: its text is not in a plan")

    def open_to(it, rule, port, *cidrs):
        for c in cidrs:
            if c:
                it["ingress"].append({"port": port, "cidr": c})

    def ports(v):
        lo, hi = v.get("from_port"), v.get("to_port")
        if str(v.get("protocol", v.get("ip_protocol"))) in ("-1", "all"):
            return "all"
        return lo if lo == hi or hi is None else f"{lo} to {hi}"

    # 2. The things that change them.
    for r in p.resources:
        t, v = r.get("type", ""), r.get("values") or {}
        if t.startswith("aws_s3_bucket_") and t in PARTS:
            for b in owners(r, "bucket", "aws_s3_bucket"):
                if t.endswith("encryption_configuration"):
                    b["default_encryption"] = True
                elif t.endswith("public_access_block"):
                    # All four switches must be on. Three out of four is a public
                    # bucket waiting for the fourth code path.
                    b["block_public_access"] = all(
                        v.get(k) for k in ("block_public_acls", "block_public_policy",
                                           "ignore_public_acls", "restrict_public_buckets"))
                elif t.endswith("versioning"):
                    cfg = v.get("versioning_configuration") or [{}]
                    b["versioning"] = (cfg[0] if isinstance(cfg, list) else cfg).get("status") == "Enabled"
                else:
                    doc, complete = p.policy(r)
                    if doc is not None and complete:
                        b["tls_only_policy"] = ch8.denies_plaintext(doc, b["name"])
                    else:
                        b["tls_only_policy"] = None
                        unread.append(["s3_buckets", f"{r['address']}: the policy text is not in "
                                                     f"the plan. {READABLE}"])
        elif t == "aws_iam_role":
            me = [items[r["address"]][1]]
            for inline in v.get("inline_policy") or []:
                if inline.get("policy"):
                    judge_policy(r, me, doc=json.loads(inline["policy"]))
            if any(i.get("policy") for i in ch8.as_list(p.unknown.get(r["address"], {}).get("inline_policy"))
                   if isinstance(i, dict)):
                judge_policy(r, me, "inline_policy")
            attach(r, me, v.get("managed_policy_arns") or [])
        elif t == "aws_iam_policy":
            judge_policy(r, [items[r["address"]][1]])
        elif t in ("aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
            kind = t.split("_")[2]
            judge_policy(r, owners(r, kind, f"aws_iam_{kind}"))
        elif t in PARTS and t.endswith("policy_attachment"):
            kinds = [k for k in ("role", "user", "group") if t == f"aws_iam_{k}_policy_attachment"]
            who = [it for k in (kinds or ("roles", "users", "groups"))
                   for it in (owners(r, k, f"aws_iam_{k.rstrip('s')}") if v.get(k) or p.points_at(r, k) else [])]
            ours = [it for a, (kt, it, _) in items.items()
                    if kt == "aws_iam_policy" and base(a) in p.points_at(r, "policy_arn")]
            for pol in ours:
                pol["used"] = True
                for it in who:
                    it.setdefault("from", []).append(pol)
            if v.get("policy_arn") and not ours:
                attach(r, who, [v["policy_arn"]])
        elif t in ("aws_security_group", "aws_default_security_group"):
            for rule in v.get("ingress") or []:
                open_to(items[r["address"]][1], rule, ports(rule),
                        *(rule.get("cidr_blocks") or []), *(rule.get("ipv6_cidr_blocks") or []))
        elif t in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            if v.get("type", "ingress") != "ingress":
                continue
            world = [*(v.get("cidr_blocks") or []), *(v.get("ipv6_cidr_blocks") or []),
                     v.get("cidr_ipv4"), v.get("cidr_ipv6")]
            there = [it for a, (kt, it, _) in items.items()
                     if "security_group" in kt and base(a) in p.points_at(r, "security_group_id")]
            if not there:       # a rule on a group that exists already is still a rule
                there = [{"id": v.get("security_group_id") or base(r["address"]), "ingress": []}]
                items[r["address"]] = ("aws_security_group", there[0], v)
            open_to(there[0], r, ports(v), *world)
        elif t == "aws_flow_log" and (v.get("vpc_id") or p.points_at(r, "vpc_id")):
            for vpc in owners(r, "vpc_id", "aws_vpc"):
                vpc["flow_logs"] = vpc["flow_logs"] or v.get("traffic_type", "ALL") == "ALL"
                if not vpc["flow_logs"]:
                    vpc["flow_logs_problem"] = f"The flow log only records {v['traffic_type']} traffic. Record ALL."

    # 3. Add up what each role ends with.
    out = {"s3_buckets": [], "iam_roles": [], "kms_keys": [], "security_groups": [], "vpcs": [],
           "cloudtrails": [],   # a generated app module is not expected to ship one
           "unread": unread, "notes": notes, "skipped": skipped}
    where = {"aws_s3_bucket": "s3_buckets", "aws_kms_key": "kms_keys", "aws_vpc": "vpcs",
             "aws_security_group": "security_groups", "aws_default_security_group": "security_groups"}
    for t, it, _ in items.values():
        for pol in it.pop("from", []):
            it["denied"] |= pol["denied"]
            it["unread"] = it.get("unread") or pol.get("unread")
            if pol["has_wildcard_allow"]:
                it["has_wildcard_allow"] = True
                it["attached_wildcards"].append(pol["name"])
        if t.startswith("aws_iam_"):
            if it["has_destructive_deny"] is not None:
                it["has_destructive_deny"] = (set(ch8.DESTRUCTIVE) <= it["denied"]
                                              or (None if it.get("unread") else False))
    for t, it, _ in items.values():
        if t.startswith("aws_iam_"):
            if t == "aws_iam_policy" and (it.pop("used", False) or not it["has_wildcard_allow"]):
                continue        # already counted on the role it is attached to
            it.pop("denied"), it.pop("unread", None)
        out[where.get(t, "iam_roles")].append(it)
    return out


def load_json(path):
    """PowerShell 5.1 writes `> plan.json` as UTF-16. Read either kind."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return json.loads(raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"))


# ---------------------------------------------------------------------------
# ACCOUNT-LEVEL vs ARTIFACT-LEVEL CHECKS
# ---------------------------------------------------------------------------
#
# Not every Chapter 8 check is answerable before deployment, and pretending
# otherwise makes the gate useless.
#
# `check_cloudtrail` asks "does this ACCOUNT have an audit trail?" Point it at a
# generated module that creates a bucket and a role and it reports HIGH, "no
# CloudTrail found" -- correctly, for an account, and meaninglessly, for a
# two-resource module. No amount of hardening that module will ever satisfy it,
# because a module is not supposed to ship an account-wide trail. A gate that
# cannot be satisfied gets switched off, and a switched-off gate protects
# nothing.
#
# So the artifact gate runs every check that can be answered from the artifact
# and DEFERS the account-level ones, by name, out loud. Deferred is not
# dropped: the account scan in Chapter 8 still runs, and still asks that
# question of the account where it makes sense.
ACCOUNT_LEVEL = {"check_cloudtrail"}


def artifact_checks(ch8):
    """The Chapter 8 checks that a pre-deploy artifact can actually answer."""
    run, deferred = [], []
    for c in ch8.ALL_CHECKS:
        (deferred if c.__name__ in ACCOUNT_LEVEL else run).append(c)
    return run, deferred


def run_artifact_checks(ch8, snap):
    run, _ = artifact_checks(ch8)
    findings = []
    for c in run:
        findings.extend(c(snap))
    findings.sort(key=lambda x: -ch8.SEV[x[0]])
    return findings


def report(findings, source, deferred, snap):
    if deferred:
        names = ", ".join(sorted(d.__name__ for d in deferred))
        print(f"(deferred to the account scan, not answerable pre-deploy: {names})\n")
    # What this verdict does not cover, said before the verdict.
    if snap.get("skipped"):
        print("NOT CHECKED, no rule for these yet: "
              + ", ".join(f"{t} x{n}" for t, n in sorted(snap["skipped"].items())))
    for n in snap.get("notes", []):
        print("NOT CHECKED:", n)
    unread = snap.get("unread", [])
    for _, what in unread:
        print("NOT READ:", what)
    if unread or snap.get("skipped") or snap.get("notes"):
        print()
    judged = sum(len(v) for k, v in snap.items()
                 if k in ("s3_buckets", "iam_roles", "kms_keys", "security_groups", "vpcs"))
    if findings:
        highs = sum(1 for f in findings if f[0] == "HIGH")
        print(f"NAKED. {len(findings)} gap(s) in {source}:\n")
        for sev, svc, res, msg in findings:
            print(f"  [{sev:<6}] {svc:<10} {res:<20} {msg}")
        print(f"\n{highs} HIGH finding(s). This generation must not reach an account.")
        return 1
    if unread or not judged:
        print(f"INCOMPLETE. No gap found in what could be read of {source}, and "
              + ("something in it could not be read. See above." if unread else
                 "there was nothing in it this gate can judge."))
        print("That is not a PASS. Do not apply on it.")
        return 2
    print(f"PASS. No findings in the {judged} thing(s) this gate judged in {source}.")
    return 0


def selftest():
    """Offline proof that the gate tells known-bad from known-good."""
    ch8 = load_ch8()
    ok = True

    for name, expect_clean in (("ai-generated-insecure.json", False),
                               ("ai-generated-hardened.json", True)):
        path = os.path.join(HERE, "fixtures", name)
        with open(path, encoding="utf-8") as fh:
            snap = json.load(fh)
        findings = run_artifact_checks(ch8, snap)
        clean = not findings
        state = "PASS" if clean else f"{len(findings)} gap(s)"
        print(f"selftest: {name:<30} -> {state}")
        if clean != expect_clean:
            print(f"selftest: FAIL: expected {'clean' if expect_clean else 'findings'}")
            ok = False

    # The deferral list is itself a claim, so test it. If someone later adds a
    # check name to ACCOUNT_LEVEL that does not exist, the gate would silently
    # run one fewer check than it reports.
    run, deferred = artifact_checks(ch8)
    known = {c.__name__ for c in ch8.ALL_CHECKS}
    unknown = ACCOUNT_LEVEL - known
    if unknown:
        print(f"selftest: FAIL: ACCOUNT_LEVEL names nothing in the Chapter 8 "
              f"scanner: {sorted(unknown)}")
        ok = False
    else:
        print(f"selftest: check split                 -> {len(run)} run, "
              f"{len(deferred)} deferred to the account scan")

    # The translator has to be tested too, or a plan could quietly produce an
    # empty snapshot and an empty snapshot passes every check.
    plan_path = os.path.join(HERE, "fixtures", "plan-weak.json")
    with open(plan_path, encoding="utf-8") as fh:
        snap = plan_to_snapshot(json.load(fh), ch8)
    n_buckets, n_roles = len(snap["s3_buckets"]), len(snap["iam_roles"])
    print(f"selftest: plan translator            -> {n_buckets} bucket(s), {n_roles} role(s)")
    if n_buckets < 1 or n_roles < 1:
        print("selftest: FAIL: translator produced an empty snapshot. An empty "
              "snapshot passes every check, which is the dangerous way to fail.")
        ok = False
    findings = run_artifact_checks(ch8, snap)
    if not findings:
        print("selftest: FAIL: the deliberately weak plan produced no findings.")
        ok = False
    else:
        print(f"selftest: weak plan via translator   -> {len(findings)} gap(s)")

    # A gate nobody can pass gets switched off, so the good plan has to pass. And
    # with its policies taken out it has to stop passing, because then nobody read
    # them.
    good = load_json(os.path.join(HERE, "fixtures", "plan-hardened.json"))
    snap = plan_to_snapshot(good, ch8)
    if run_artifact_checks(ch8, snap) or snap["unread"]:
        print("selftest: FAIL: the hardened plan does not pass.")
        ok = False
    for r in good["planned_values"]["root_module"]["resources"]:
        r["values"].pop("policy", None)
    blind = plan_to_snapshot(good, ch8)["unread"]
    print(f"selftest: hardened plan              -> PASS, and {len(blind)} unread with its policies hidden")
    if len(blind) != 2:
        print("selftest: FAIL: a hidden policy was not reported as unread.")
        ok = False

    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Pre-deploy gate for generated infrastructure.")
    ap.add_argument("--plan", help="terraform show -json output")
    ap.add_argument("--snapshot", help="a Chapter 8 style snapshot JSON")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    ch8 = load_ch8()
    if args.plan or args.snapshot:
        path = args.plan or args.snapshot
        try:
            snap = load_json(path)
        except (OSError, ValueError) as exc:
            print(f"INCOMPLETE. {path} could not be read as JSON: {exc}")
            return 2
        if args.plan:
            if "planned_values" not in snap or snap.get("errored"):
                print(f"INCOMPLETE. {path} is not a finished plan. Make one with:\n"
                      "  terraform plan -out plan.out\n  terraform show -json plan.out > plan.json")
                return 2
            snap = plan_to_snapshot(snap, ch8)
        _, deferred = artifact_checks(ch8)
        return report(run_artifact_checks(ch8, snap), os.path.basename(path), deferred, snap)

    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
