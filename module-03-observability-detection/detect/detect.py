#!/usr/bin/env python3
"""
hwz-detect :: the secure script that proves your account is flying blind.

Module 1's scanner (hwz-scan) answers "is the door locked?" This one answers a
different question: "if someone walks through it, will you ever know?" Posture
and detection are two different jobs. A hardened foundation with no detection is
a house with good locks and no alarm: safe until it isn't, and silent when it
isn't.

Two detection surfaces, because that is what the foundation actually gives you:

  APP LAYER   CloudWatch metric filters + alarms on the app log group. Your API
              (Module 2) writes a structured line for every request, so 401/403
              floods and 429 cost-cap rejections are visible right there.

  CONTROL PLANE   EventBridge rules on CloudTrail management events. The foundation
              trail delivers to S3 (for Athena history), not to CloudWatch Logs,
              so real-time control-plane detection rides EventBridge, not metric
              filters: someone stopping the trail, opening a security group to the
              world, or using the root account fires a rule the instant it happens.

  BEHAVIORAL / POSTURE   GuardDuty (managed behavioral detection), AWS Config
              (posture + drift history), Security Hub CSPM (one prioritized view).

How the course uses it:
  1. Deploy the detection layer WEAK (blind) on top of the hardened foundation.
  2. Run this. It FAILS loudly across all three surfaces. You are blind.
  3. Attack the stack (Module 2's harness) and review the logs. The evidence is
     in CloudTrail and the app log, but nothing told you.
  4. Harden the detection layer (one profile flip). Everything comes up.
  5. Run this again: PASS. Re-run the attack: an alarm fires, an EventBridge rule
     publishes, a finding lands in Security Hub CSPM. Now you can see.

Same split as hwz-scan on purpose: collect_live() turns the account into a plain
snapshot dict, run_checks() judges it. So the logic is testable with no AWS at
all: `python detect.py --selftest` runs the checks against a known-blind and a
known-wired fixture and proves them.

(C) 2026 Vigilantia Technologies INC. All rights reserved.
"""
import argparse, fnmatch, json, operator, os, re, sys

SEV = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

# App-layer signals, watched with CloudWatch metric filters on the app log group.
REQUIRED_METRIC_FILTERS = {
    "unauthorized-access": ("HIGH",
        "No metric filter for repeated 401/403 in the app log. Credential stuffing "
        "and token abuse pass unseen."),
    "cost-cap-breach": ("HIGH",
        "No metric filter for 429 cost-cap rejections. The unbounded-consumption "
        "attack (LLM06) triggers no alarm."),
}

# Control-plane signals, watched with EventBridge rules on CloudTrail events.
REQUIRED_EVENTBRIDGE_RULES = {
    "cloudtrail-tamper": ("HIGH",
        "No EventBridge rule for StopLogging / DeleteTrail / UpdateTrail. An "
        "attacker blinding your audit trail is itself unaudited."),
    "sg-open-to-world": ("MEDIUM",
        "No EventBridge rule for AuthorizeSecurityGroupIngress to 0.0.0.0/0. "
        "Someone re-opening the door leaves no alert."),
    "root-account-use": ("MEDIUM",
        "No EventBridge rule for root account usage. Root should never be used; "
        "when it is, you want to know inside a minute."),
}


# ---------------------------------------------------------------------------
# WHAT EACH SIGNAL LOOKS LIKE
#
# A name proves nothing. A filter called unauthorized-access can count 500s, and
# a rule changed outside Terraform keeps its name. So the checks
# below ask the only question that matters: would this pattern match the attack?
# ---------------------------------------------------------------------------
def log_line(status):
    """The audit line every producer in this module writes."""
    return {"audit": True, "request_id": "r-1", "route": "/v1/complete",
            "principal": "attacker_mallory", "status": status,
            "detail": "sample", "tokens": 0, "cost_usd": 0.0}


FILTER_STATUSES = {"unauthorized-access": (401, 403), "cost-cap-breach": (429,)}
CLEAN_STATUS = 200


def _api_call(source, name, params, user="IAMUser", kind="AWS API Call via CloudTrail"):
    return {"version": "0", "id": "e-1", "source": source, "account": "123456789012",
            "time": "2026-01-01T00:00:00Z", "region": "us-east-1", "resources": [],
            "detail-type": kind,
            "detail": {"eventVersion": "1.10", "eventSource": source.replace("aws.", "") + ".amazonaws.com",
                       "eventName": name, "awsRegion": "us-east-1", "readOnly": False,
                       "managementEvent": True, "eventCategory": "Management",
                       "eventType": "AwsApiCall" if "API" in kind else "AwsConsoleSignIn",
                       "recipientAccountId": "123456789012",
                       "userIdentity": {"type": user, "accountId": "123456789012",
                                        "arn": "arn:aws:iam::123456789012:" + ("root" if user == "Root" else "user/mallory")},
                       "requestParameters": params}}


def _ingress(ranges, field, cidr):
    return _api_call("aws.ec2", "AuthorizeSecurityGroupIngress", {
        "groupId": "sg-1", "ipPermissions": {"items": [{
            "ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
            ranges: {"items": [{field: cidr}]}}]}})


# Every sample under a signal must be matched, by one rule or by several.
RULE_SAMPLES = {
    "cloudtrail-tamper": {n: [_api_call("aws.cloudtrail", n, {"name": "hwz-lab-trail"})]
                          for n in ("StopLogging", "DeleteTrail", "UpdateTrail")},
    "sg-open-to-world": {
        "ingress from 0.0.0.0/0": [_ingress("ipRanges", "cidrIp", "0.0.0.0/0")],
        "ingress from ::/0": [_ingress("ipv6Ranges", "cidrIpv6", "::/0")]},
    "root-account-use": {
        "a root API call": [_api_call("aws.iam", "CreateAccessKey", None, "Root")],
        # AWS's own pages spell this detail-type two ways. Either one counts.
        "a root console sign-in": [
            _api_call("aws.signin", "ConsoleLogin", None, "Root", "AWS Console Sign In via CloudTrail"),
            _api_call("aws.signin", "ConsoleLogin", None, "Root", "AWS Console Signin via CloudTrail")]},
}
GUARDDUTY_FINDING = {
    "version": "0", "id": "e-1", "source": "aws.guardduty", "account": "123456789012",
    "time": "2026-01-01T00:00:00Z", "region": "us-east-1", "resources": [],
    "detail-type": "GuardDuty Finding",
    "detail": {"schemaVersion": "2.0", "severity": 8, "accountId": "123456789012",
               "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"}}

# EventBridge has a second "on" state, which also delivers read-only events.
RULE_ON = ("ENABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS")


OPS = {"=": operator.eq, "!=": operator.ne, ">": operator.gt, "<": operator.lt,
       ">=": operator.ge, "<=": operator.le}
MISSING = object()


def filter_matches(pattern, line):
    """Does a CloudWatch Logs JSON filter pattern match this line? Reads the
    { $.field = 401 && ... } form. Returns None for any other form, so the
    caller can ask AWS instead of guessing."""
    m = re.fullmatch(r"\s*\{(.*)\}\s*", pattern or "", re.S)
    if not m:
        return None
    toks = re.findall(r'\s*(\(|\)|&&|\|\||>=|<=|!=|=|<|>|"[^"]*"|\$\.\w+|[^\s()&|=<>!]+|\S)', m.group(1))

    def compare():
        if toks[0] == "(":
            toks.pop(0); v = either()
            if toks.pop(0) != ")":
                raise ValueError
            return v
        sel, op, val = toks.pop(0), toks.pop(0), toks.pop(0)
        if not sel.startswith("$.") or op not in OPS:
            raise ValueError
        have = line.get(sel[2:])
        if re.fullmatch(r"[-+]?\d+(\.\d+)?", val):
            return type(have) in (int, float) and OPS[op](have, float(val))
        if re.fullmatch(r'"[^"*%]*"|\w+', val) and op in ("=", "!=") and isinstance(have, str):
            return OPS[op](have, val.strip('"'))
        raise ValueError

    def both():
        v = compare()
        while toks and toks[0] == "&&":
            toks.pop(0); v = compare() and v
        return v

    def either():
        v = both()
        while toks and toks[0] == "||":
            toks.pop(0); v = both() or v
        return v
    try:
        v = either()
        return None if toks else v
    except (ValueError, IndexError, TypeError):
        return None


def event_matches(pattern, event):
    """Does an EventBridge pattern match this event? Returns None when the
    pattern uses an operator not handled here, so the caller can ask AWS."""
    def leaf(want, have):
        if not isinstance(want, dict):
            return type(want) is type(have) and want == have
        (op, v), = want.items()
        if op == "exists":
            return v is (have is not MISSING)
        if have is MISSING:
            return False
        if op == "anything-but" and not isinstance(v, dict):
            return have not in (v if isinstance(v, list) else [v])
        if op == "numeric":
            if type(have) not in (int, float):
                return False
            return all(OPS[o](have, n) for o, n in zip(v[::2], v[1::2]))
        if op in ("prefix", "suffix", "equals-ignore-case", "wildcard") and isinstance(v, str):
            if not isinstance(have, str):
                return False
            return {"prefix": have.startswith(v), "suffix": have.endswith(v),
                    "equals-ignore-case": have.lower() == v.lower(),
                    "wildcard": re.fullmatch(".*".join(map(re.escape, v.split("*"))), have, re.S) is not None}[op]
        raise ValueError(op)

    def node(pat, ev):
        if isinstance(ev, list):                       # an array of objects matches if one of them does
            return any(node(pat, x) for x in ev)
        for k, want in pat.items():
            if k == "$or":
                if not any(node(alt, ev) for alt in want):
                    return False
                continue
            have = ev.get(k, MISSING) if isinstance(ev, dict) else MISSING
            if isinstance(want, dict):
                if have is MISSING:
                    have = {}
                if not node(want, have):
                    return False
            else:
                vals = have if isinstance(have, list) and have else [MISSING if have == [] else have]
                if not any(leaf(w, x) for w in want for x in vals):
                    return False
        return True
    try:
        return node(pattern, event) if pattern else False
    except (ValueError, KeyError, AttributeError, TypeError):
        return None


def counted(mf):
    """The statuses this filter really counts. A filter that also counts clean
    200s holds its alarm red for ever, so it counts as nothing."""
    if mf.get("value") == "0":
        return set()
    if "counts" in mf:                                 # AWS judged the pattern for us
        hit = set(mf["counts"])
    else:
        hit = {st for st in (401, 403, 429, CLEAN_STATUS)
               if filter_matches(mf.get("pattern"), log_line(st))}
    return set() if CLEAN_STATUS in hit else hit


def rule_catches(rule, name, events):
    if "catches" in rule:                              # AWS judged the pattern for us
        return name in rule["catches"]
    return any(event_matches(rule.get("pattern"), e) for e in events)


# ---------------------------------------------------------------------------
# CHECKS  (pure functions over a snapshot dict; no AWS in here)
# ---------------------------------------------------------------------------
def check_metric_filters(snap):
    """Is each required signal being counted anywhere?

    Judged by the pattern, never by the name. This check answers "is this signal
    counted somewhere"; check_filter_coverage answers the harder question of
    whether it is counted on every group that receives events.
    """
    f = []
    filters = snap.get("metric_filters", [])
    seen = set().union(*(counted(m) for m in filters))
    for key, (sev, msg) in REQUIRED_METRIC_FILTERS.items():
        lost = [st for st in FILTER_STATUSES[key] if st not in seen]
        if not lost:
            continue
        if any(key in m.get("name", "") for m in filters):
            msg = (f"A filter with this name exists, but no pattern counts status "
                   f"{' or '.join(map(str, lost))}. The match is on a JSON number, "
                   "and on nothing a clean 200 also matches.")
        elif len(lost) < len(FILTER_STATUSES[key]):
            msg = f"Nothing counts status {lost[0]} in the app log. " + msg.split(". ", 1)[1]
        f.append((sev, "cw-filter", key, msg))
    return f


# What attack/emit.py sends inside one minute.
BURST = {401: 6, 403: 6, 429: 2}
ALARM_OPS = {"GreaterThanOrEqualToThreshold": operator.ge, "GreaterThanThreshold": operator.gt}


def would_fire(alarm, mf):
    """Would the lab's own attack trip this alarm? Each match adds a 1, so only a
    Sum or a SampleCount can climb. An Average of ones never gets past 1."""
    n = max((BURST[st] for st in counted(mf) if st in BURST), default=None)
    op = alarm.get("operator") or ""
    if n is None or alarm.get("threshold") is None or not (op in ALARM_OPS or op.startswith("LessThan")):
        return True                                    # metric math, anomaly bands: not ours to judge
    if op not in ALARM_OPS:                            # fires when it is quiet, not when it is loud
        return False
    return ALARM_OPS[op](n if alarm.get("statistic") in ("Sum", "SampleCount") else 1,
                         alarm["threshold"])


def check_alarms(snap):
    """Every app-layer metric filter needs an alarm, and every alarm needs an
    action (the SNS topic). A metric with no alarm is a number nobody reads."""
    f = []
    for mf in snap.get("metric_filters", []):
        mine = [a for a in snap.get("alarms", []) if a.get("metric") == mf.get("metric_name")
                and a.get("namespace") == mf.get("namespace")]
        paging = [a for a in mine if any(":sns:" in x for x in a.get("alarm_actions") or [])]
        if not mine:
            f.append(("MEDIUM", "cw-alarm", mf["name"],
                      "Metric filter exists but no alarm watches it. The signal is "
                      "recorded and ignored."))
        elif not paging:
            f.append(("MEDIUM", "cw-alarm", mf["name"],
                      "Alarm exists but has no SNS action. It turns red on a dashboard "
                      "nobody is looking at and pages no one."))
        elif not any(a.get("actions_enabled", True) for a in paging):
            f.append(("MEDIUM", "cw-alarm", mf["name"],
                      "Alarm exists but its actions are switched off. It turns red and "
                      "pages no one. Turn on alarm actions."))
        elif not any(a.get("actions_enabled", True) and would_fire(a, mf) for a in paging):
            a = paging[0]
            f.append(("MEDIUM", "cw-alarm", mf["name"],
                      f"Alarm exists but this lab's attack would not trip it ({a.get('statistic')}, "
                      f"threshold {a.get('threshold'):g}). Use Sum, at 5 or under for 401/403 and 1 for 429."))
    return f


def judge_rules(snap, key, samples):
    """Follow one signal from pattern to state to topic. Returns None if every
    sample reaches a topic, else what broke."""
    rules = snap.get("eventbridge_rules", [])
    hit = [r for r in rules if any(rule_catches(r, n, e) for n, e in samples.items())]
    if not hit:
        return "pattern" if any(key in r.get("name", "") for r in rules) else "absent"
    on = [r for r in hit if r.get("state") in RULE_ON]
    if not on:
        return "disabled"
    wired = [r for r in on if r.get("targets_sns")]
    if not wired:
        return "refused" if any(r.get("topic_refuses") for r in on) else "no-target"
    return [n for n, e in samples.items() if not any(rule_catches(r, n, e) for r in wired)] or None


RULE_BROKE = {
    "pattern": "A rule with this name exists, but its event pattern does not match "
               "this activity. It will never fire.",
    "disabled": "Rule exists but is DISABLED. A paused detection is no detection.",
    "no-target": "Rule matches but has no SNS target. It notices and tells no one.",
    "refused": "Rule targets a topic whose access policy does not let EventBridge "
               "publish. It notices, the topic refuses, and no one is told. Allow "
               "events.amazonaws.com to sns:Publish.",
}


def check_eventbridge_rules(snap):
    """Something must match each control-plane signal, be ENABLED, and reach the
    alert topic. The rule can be called anything."""
    f = []
    for key, (sev, msg) in REQUIRED_EVENTBRIDGE_RULES.items():
        broke = judge_rules(snap, key, RULE_SAMPLES[key])
        if not broke:
            continue
        if isinstance(broke, list):
            f.append((sev, "eventbridge", key,
                      f"The rule misses part of this signal: {', '.join(broke)}. "
                      "An attacker only needs the part you left out."))
        else:
            f.append(("MEDIUM" if broke in ("no-target", "refused") else sev,
                      "eventbridge", key, RULE_BROKE.get(broke, msg)))
    return f


def check_alert_path(snap):
    """SNS topic with at least one CONFIRMED subscription. Alarms, EventBridge
    rules, and GuardDuty all publish here; with no confirmed subscriber they fire
    into the void."""
    f = []
    topic = snap.get("alert_topic")
    if not topic or not topic.get("exists"):
        f.append(("HIGH", "sns", "-",
                  "No alert SNS topic. Alarms, rules, and findings have nowhere to go."))
        return f
    if topic.get("aws_managed_key"):
        f.append(("HIGH", "sns", topic.get("name", "-"),
                  "Alert topic is encrypted with the AWS managed key (aws/sns). "
                  "CloudWatch and EventBridge cannot use that key, so nothing is "
                  "delivered. Use a customer managed key, or none."))
    if topic.get("confirmed_subscriptions", 0) < 1:
        f.append(("HIGH", "sns", topic.get("name", "-"),
                  "Alert topic has no confirmed subscription. The student has not "
                  "confirmed the email AWS sent, so every alert is published to silence."))
    return f


def check_guardduty(snap):
    f = []
    if not snap.get("guardduty", {}).get("enabled"):
        f.append(("HIGH", "guardduty", "-",
                  "GuardDuty is off. No behavioral detection on CloudTrail, DNS, or "
                  "VPC flow logs. The managed baseline every account should have."))
    elif "eventbridge" not in unread(snap):
        broke = judge_rules(snap, "guardduty", {"finding": [GUARDDUTY_FINDING]})
        if broke:
            f.append(("MEDIUM", "guardduty", "-",
                      "GuardDuty is on but no working EventBridge rule sends its findings "
                      "to the alert topic. It finds, and nobody hears it. "
                      + RULE_BROKE.get(broke, "")))
    return f


def check_config(snap):
    f = []
    cfg = snap.get("config", {})
    if not cfg.get("recording"):
        f.append(("MEDIUM", "config", "-",
                  "AWS Config is not recording. No posture history and no drift "
                  "detection: you cannot prove what changed or when."))
    elif cfg.get("rules", 0) < 1:
        f.append(("LOW", "config", "-",
                  "Config records but has no rules. Recording without evaluation is "
                  "storage, not compliance."))
    return f


def check_security_hub(snap):
    f = []
    if not snap.get("security_hub", {}).get("enabled"):
        f.append(("MEDIUM", "sec-hub", "-",
                  "Security Hub CSPM is off. GuardDuty and Config findings stay in "
                  "separate consoles instead of one prioritized view."))
    return f


def check_cloudtrail_queryable(snap):
    """The chapter teaches Athena-over-CloudTrail for cheap historical hunting.
    That only works if the trail is delivering to S3 (the hardened foundation
    ensures this). Surfaced as a low reminder, not a blocker."""
    f = []
    ct = snap.get("cloudtrail", {})
    if ct.get("stopped"):
        f.append(("HIGH", "athena", ct["stopped"],
                  "The trail is switched off or failing, or its state could not be read. "
                  "A stopped trail records nothing new. "
                  "EventBridge gets its API call events from a trail that is logging, "
                  "so the control-plane rules are deaf too. Start logging."))
    elif not ct.get("delivering_to_s3"):
        f.append(("LOW", "athena", "-",
                  "CloudTrail is not delivering to S3, so Athena historical queries "
                  "have no data. Detection can watch the present but cannot hunt the past."))
    return f


# ---------------------------------------------------------------------------
# LOG DELIVERY: the half of the chain the first version of this scanner
# never checked.
#
# Everything above judges what happens AFTER a log event exists. These four
# judge whether an event exists at all. Detection is arithmetic on a stream;
# with no stream, the most carefully configured filter in the account counts
# zero forever and reports nothing wrong while it does it.
#
# AWS answers "how does output become a log event" three different ways, and
# the failure mode is different in each, so each gets its own check.
# ---------------------------------------------------------------------------
def check_lambda_delivery(snap):
    """Lambda always delivers. What it does badly is CHOOSE."""
    f = []
    for fn in snap.get("producers", {}).get("lambda", []):
        name = fn.get("name", "?")
        if not fn.get("group_declared"):
            f.append(("MEDIUM", "log-delivery", name,
                      "Lambda log group was never declared in code, so AWS creates it "
                      "on first invoke with retention 'Never expire' and no KMS. You pay "
                      "to store output forever and you did not decide to."))
            continue
        if not fn.get("retention_days"):
            f.append(("MEDIUM", "log-delivery", name,
                      "Lambda log group has no retention. Logs accumulate until "
                      "someone notices the bill."))
        if not fn.get("kms"):
            f.append(("LOW", "log-delivery", name,
                      "Lambda log group is not encrypted with a customer-managed key."))
    return f


def check_container_delivery(snap):
    """A task with no log driver is a perfectly healthy task with no evidence."""
    f = []
    for c in snap.get("producers", {}).get("containers", []):
        label = f"{c.get('family', '?')}/{c.get('container', '?')}"
        if not c.get("log_driver"):
            f.append(("HIGH", "log-delivery", label,
                      "Container has no logConfiguration. Its stdout goes to the "
                      "container runtime and dies with the task. The task still runs, "
                      "still exits zero, still reports healthy, nothing turns red."))
        elif c["log_driver"] in ("json-file", "journald"):
            f.append(("HIGH", "log-delivery", label,
                      f"Container logs with the {c['log_driver']} driver, which writes to "
                      "the host's own disk. Nothing leaves the machine."))
    return f


def check_ec2_delivery(snap):
    """Three things must all be true on EC2, and the box reports none of them."""
    f = []
    for i in snap.get("producers", {}).get("ec2", []):
        iid = i.get("id", "?")
        if i.get("can_put_logs") is False:            # None means IAM could not be read
            f.append(("HIGH", "log-delivery", iid,
                      "Instance role cannot call logs:PutLogEvents. Whatever the "
                      "application writes stays on a disk that is deleted with the "
                      "instance."))
        elif not i.get("streams_seen"):
            f.append(("HIGH", "log-delivery", iid,
                      "Instance has permission to ship but no log stream has appeared. "
                      "The CloudWatch agent is not installed, not running, or not "
                      "configured for this file. Nothing errors; nothing arrives."))
    return f


def check_filter_coverage(snap):
    """THE one that matters most.

    A metric filter is scoped to exactly ONE log group. It does not follow your
    application and it does not search the account. Attach your filters to the
    app log group while a Lambda delivers to /aws/lambda/<fn> and that Lambda is
    invisible, filters present, alarms present, dashboards green, nothing
    counted. This check compares the groups that RECEIVE logs against the groups
    that are WATCHED, and reports the difference.
    """
    f = []
    for group in sorted(snap.get("delivering_log_groups", [])):
        # A filter recorded without a log group sits on the app group.
        mine = [mf for mf in snap.get("metric_filters", [])
                if (mf.get("log_group") or snap.get("app_log_group", "/hwz-lab/app")) == group]
        seen = set().union(*(counted(mf) for mf in mine))
        lost = [k for k, need in FILTER_STATUSES.items() if not set(need) <= seen]
        if not mine:
            f.append(("HIGH", "filter-coverage", group,
                      "This log group receives events and has no metric filter on it. "
                      "The producer writing here is invisible to detection no matter how "
                      "good the filters on your other groups are."))
        elif lost:
            f.append(("HIGH", "filter-coverage", group,
                      "This log group receives events but its filters do not count: "
                      + ", ".join(lost) + ". That signal is invisible here."))
    return f


ALL_CHECKS = [check_metric_filters, check_alarms, check_eventbridge_rules,
              check_alert_path, check_guardduty, check_config,
              check_security_hub, check_cloudtrail_queryable,
              check_lambda_delivery, check_container_delivery,
              check_ec2_delivery, check_filter_coverage]


# A surface AWS would not let us read gets no verdict at all. Judging an empty
# answer would invent a gap, or worse, hide one.
NEEDS = {check_metric_filters: ["cw-filter"], check_alarms: ["cw-filter", "cw-alarm"],
         check_eventbridge_rules: ["eventbridge"], check_alert_path: ["sns"],
         check_guardduty: ["guardduty"], check_config: ["config"],
         check_security_hub: ["sec-hub"], check_cloudtrail_queryable: ["athena"],
         check_filter_coverage: ["cw-filter"]}


def unread(snap):
    return {u["surface"] for u in snap.get("unread", [])}


def not_checked(snap):
    """(surface, why) for everything this run could not judge. Any entry here
    means the result is not a PASS, however few gaps were found."""
    out = [(u["surface"], u["why"]) for u in snap.get("unread", [])]
    if (not any(snap.get("producers", {}).values()) and not snap.get("delivering_log_groups")
            and "log-delivery" not in unread(snap)):
        out.append(("log-delivery", "nothing in this project writes a log: no Lambda, "
                    "container or instance, and the app log group is empty"))
    return out


def run_checks(snap):
    findings = []
    for c in ALL_CHECKS:
        if not unread(snap) & set(NEEDS.get(c, [])):
            findings.extend(c(snap))
    findings.sort(key=lambda x: -SEV[x[0]])
    return findings


# ---------------------------------------------------------------------------
# LIVE COLLECTION  (boto3; only imported when actually reading an account)
# ---------------------------------------------------------------------------
def pages(client, op, key, **kw):
    """Every item from every page. AWS cuts most lists at 100, and a rule on
    page two is still a rule."""
    for page in client.get_paginator(op).paginate(**kw):
        yield from page.get(key) or []


# These mean the session itself is dead, so no surface can be read.
DEAD_SESSION = ("ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId",
                "UnrecognizedClientException", "SignatureDoesNotMatch", "AuthFailure")


def allows_put_logs(docs):
    """Would these IAM policy documents let the role call logs:PutLogEvents?"""
    allowed = False
    for doc in docs:
        doc = json.loads(doc) if isinstance(doc, str) else doc
        st = doc.get("Statement", [])
        for x in st if isinstance(st, list) else [st]:
            acts = x.get("Action", x.get("NotAction", []))
            hit = any(fnmatch.fnmatchcase("logs:putlogevents", p.lower())
                      for p in ([acts] if isinstance(acts, str) else acts))
            if hit is ("NotAction" in x):
                continue
            if x.get("Effect") == "Deny" and x.get("Resource") in ("*", ["*"]):
                return False
            allowed = allowed or x.get("Effect") == "Allow"
    return allowed


def lets_eventbridge_publish(policy):
    """Does this SNS topic policy name EventBridge? The default policy only
    names the account, and that does not cover a service."""
    for x in json.loads(policy or "{}").get("Statement", []):
        who, acts = x.get("Principal"), x.get("Action", [])
        svc = who.get("Service", []) if isinstance(who, dict) else []
        named = "events.amazonaws.com" in ([svc] if isinstance(svc, str) else svc)
        anyone = who in ("*", {"AWS": "*"}) and not x.get("Condition")
        if x.get("Effect") == "Allow" and (named or anyone) and any(
                fnmatch.fnmatchcase("sns:publish", a.lower())
                for a in ([acts] if isinstance(acts, str) else acts)):
            return True
    return False


def collect_live(project, region):
    import boto3
    from botocore.exceptions import ClientError
    prefix = project
    snap = {"region": region, "metric_filters": [], "alarms": [], "eventbridge_rules": [],
            "alert_topic": {"exists": False}, "guardduty": {}, "config": {},
            "security_hub": {}, "cloudtrail": {},
            "app_log_group": f"/{prefix}-lab/app",
            "producers": {"lambda": [], "containers": [], "ec2": []},
            "delivering_log_groups": [], "unread": []}

    # -----------------------------------------------------------------------
    # Every surface is read on its own. A missing permission on one service must
    # cost you that one check and nothing else. It must also be SAID: a denied
    # read that comes back as an empty list looks exactly like a clean account.
    # -----------------------------------------------------------------------
    def read(surface, fn):
        try:
            fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in DEAD_SESSION:
                raise
            snap["unread"].append({"surface": surface, "why":
                                   f"AWS refused {exc.operation_name} ({err.get('Code')})"})

    logs = boto3.client("logs", region_name=region)
    groups = {}

    def read_groups():
        for g in pages(logs, "describe_log_groups", "logGroups"):
            groups[g["logGroupName"]] = {"retention_days": g.get("retentionInDays"),
                                         "kms": bool(g.get("kmsKeyId"))}
    read("log-delivery", read_groups)
    groups_read = not snap["unread"]
    mine = [g for g in groups if prefix in g]

    def read_filters():
        for mf in pages(logs, "describe_metric_filters", "metricFilters"):
            name, group = mf.get("filterName", ""), mf.get("logGroupName", "")
            if prefix not in name and prefix not in group:
                continue
            xf = (mf.get("metricTransformations") or [{}])[0]
            rec = {"name": name, "metric_name": xf.get("metricName"),
                   "namespace": xf.get("metricNamespace"), "value": xf.get("metricValue"),
                   "pattern": mf.get("filterPattern", ""),
                   # WHICH group this filter watches. A filter is scoped to exactly
                   # one; without recording that, coverage cannot be judged.
                   "log_group": group}
            if filter_matches(rec["pattern"], log_line(401)) is None:
                # A form we do not read ourselves. AWS will judge it for free.
                sts = (401, 403, 429, CLEAN_STATUS)
                hits = logs.test_metric_filter(
                    filterPattern=rec["pattern"],
                    logEventMessages=[json.dumps(log_line(x)) for x in sts])["matches"]
                rec["counts"] = [sts[h["eventNumber"] - 1] for h in hits]
            snap["metric_filters"].append(rec)
    read("cw-filter", read_filters)

    def read_alarms():
        cw = boto3.client("cloudwatch", region_name=region)
        watched = {(m["namespace"], m["metric_name"]) for m in snap["metric_filters"]}
        for a in pages(cw, "describe_alarms", "MetricAlarms"):
            # A metric math alarm keeps its metrics in a list instead.
            for m in [a] + [q["MetricStat"]["Metric"] for q in a.get("Metrics") or [] if q.get("MetricStat")]:
                if (m.get("Namespace"), m.get("MetricName")) in watched:
                    snap["alarms"].append({"metric": m["MetricName"], "namespace": m["Namespace"],
                                           "actions_enabled": a.get("ActionsEnabled", True),
                                           "statistic": a.get("Statistic"), "threshold": a.get("Threshold"),
                                           "operator": a.get("ComparisonOperator") if a.get("Statistic") else None,
                                           "alarm_actions": a.get("AlarmActions", [])})
    read("cw-alarm", read_alarms)

    sns = boto3.client("sns", region_name=region)
    topics = {}

    def topic(arn):
        if arn not in topics:
            at = sns.get_topic_attributes(TopicArn=arn).get("Attributes", {})
            subs = pages(sns, "list_subscriptions_by_topic", "Subscriptions", TopicArn=arn)
            topics[arn] = {
                "exists": True, "name": arn.split(":")[-1],
                "aws_managed_key": at.get("KmsMasterKeyId", "").endswith("alias/aws/sns"),
                "eventbridge_ok": lets_eventbridge_publish(at.get("Policy")),
                # Until the email is confirmed this reads PendingConfirmation, not an ARN.
                "confirmed_subscriptions": sum(1 for s in subs if s.get("SubscriptionArn", "").startswith("arn:"))}
        return topics[arn]

    used = {x for a in snap["alarms"] for x in a["alarm_actions"] if ":sns:" in x}

    def read_rules():
        ev = boto3.client("events", region_name=region)
        samples = {n: e for s in RULE_SAMPLES.values() for n, e in s.items()}
        samples["finding"] = [GUARDDUTY_FINDING]
        for r in pages(ev, "list_rules", "Rules"):
            if not r.get("EventPattern"):              # a schedule, not a detection
                continue
            rec = {"name": r.get("Name", ""), "state": r.get("State"),
                   "pattern": json.loads(r["EventPattern"]), "targets_sns": False}
            if any(event_matches(rec["pattern"], e) is None for es in samples.values() for e in es):
                rec["catches"] = [n for n, es in samples.items() if any(ev.test_event_pattern(
                    EventPattern=r["EventPattern"], Event=json.dumps(e))["Result"] for e in es)]
            if prefix not in rec["name"] and not any(rule_catches(rec, n, e) for n, e in samples.items()):
                continue
            for t in pages(ev, "list_targets_by_rule", "Targets", Rule=rec["name"]):
                if ":sns:" not in t.get("Arn", ""):
                    continue
                # With a role on the target EventBridge uses that; without one the
                # topic's own policy has to let it in.
                if t.get("RoleArn") or topic(t["Arn"])["eventbridge_ok"]:
                    rec["targets_sns"] = True
                else:
                    rec["topic_refuses"] = True
                used.add(t["Arn"])
            snap["eventbridge_rules"].append(rec)
    read("eventbridge", read_rules)

    def read_topics():
        # The topic that matters is the one the alarms and rules publish to. Only
        # when nothing publishes anywhere do we go looking for one by name.
        arns = used or {t["TopicArn"] for t in pages(sns, "list_topics", "Topics")
                        if prefix in t["TopicArn"].split(":")[-1] and "alert" in t["TopicArn"].lower()}
        found = [topic(a) for a in sorted(arns)]
        if found:                                      # judge the weakest one in use
            snap["alert_topic"] = min(found, key=lambda t: (not t["aws_managed_key"], t["confirmed_subscriptions"]))
    read("sns", read_topics)

    def read_guardduty():
        gd = boto3.client("guardduty", region_name=region)
        snap["guardduty"] = {"enabled": any(
            gd.get_detector(DetectorId=d).get("Status") == "ENABLED"
            for d in pages(gd, "list_detectors", "DetectorIds"))}
    read("guardduty", read_guardduty)

    def read_config():
        cfg = boto3.client("config", region_name=region)
        recording = any(r.get("recording") for r in
                        cfg.describe_configuration_recorder_status()
                        .get("ConfigurationRecordersStatus", []))
        snap["config"] = {"recording": recording,
                          "rules": sum(1 for _ in pages(cfg, "describe_config_rules", "ConfigRules"))}
    read("config", read_config)

    def read_hub():
        try:
            boto3.client("securityhub", region_name=region).describe_hub()
            snap["security_hub"] = {"enabled": True}
        except ClientError as exc:
            # How AWS says "not switched on". Anything else is a failed read.
            err = exc.response.get("Error", {})
            if err.get("Code") not in ("InvalidAccessException", "ResourceNotFoundException"):
                raise
            snap["security_hub"] = {"enabled": False}
    read("sec-hub", read_hub)

    def read_trails():
        ct = boto3.client("cloudtrail", region_name=region)
        stopped = None
        for t in ct.describe_trails().get("trailList", []):
            if not t.get("S3BucketName"):
                continue
            # By ARN: a multi-region trail from another region is only found that way.
            # Not allowed to ask is not the same as on.
            try:
                st = ct.get_trail_status(Name=t["TrailARN"])
            except Exception:
                st = {}
            if st.get("IsLogging") and not st.get("LatestDeliveryError"):
                snap["cloudtrail"] = {"delivering_to_s3": True}
                return
            stopped = t["Name"]
        snap["cloudtrail"] = {"delivering_to_s3": False, "stopped": stopped}
    read("athena", read_trails)

    # -----------------------------------------------------------------------
    # PRODUCERS: who actually writes into a log group.
    # -----------------------------------------------------------------------
    prod = snap["producers"]
    delivering = set()

    def read_lambda():
        lam = boto3.client("lambda", region_name=region)
        for fn in pages(lam, "list_functions", "Functions"):
            if prefix not in fn.get("FunctionName", ""):
                continue
            # A function can be pointed at a group of your choosing.
            lg = (fn.get("LoggingConfig") or {}).get("LogGroup") or f"/aws/lambda/{fn['FunctionName']}"
            meta = groups.get(lg)
            prod["lambda"].append({
                "name": fn["FunctionName"],
                "log_group": lg,
                # Declared in code, or created by the service on first invoke?
                # We cannot see Terraform from here, but a group with neither
                # retention nor a key is the service default in all but name.
                "group_declared": bool(meta and (meta["retention_days"] or meta["kms"])),
                "retention_days": (meta or {}).get("retention_days"),
                "kms": (meta or {}).get("kms", False),
            })
            if lg in groups:
                delivering.add(lg)
    if groups_read:                                    # no groups, no verdict on them
        read("log-delivery", read_lambda)

    def read_ecs():
        ecs = boto3.client("ecs", region_name=region)
        newest = {}                                    # an old revision runs nothing new
        for arn in pages(ecs, "list_task_definitions", "taskDefinitionArns", status="ACTIVE"):
            fam, rev = arn.split("/")[-1].rsplit(":", 1)
            if prefix in fam:
                newest[fam] = max(int(rev), newest.get(fam, 0))
        for fam, rev in sorted(newest.items()):
            td = ecs.describe_task_definition(taskDefinition=f"{fam}:{rev}")["taskDefinition"]
            for c in td.get("containerDefinitions", []):
                lc = c.get("logConfiguration") or {}
                lg = (lc.get("options") or {}).get("awslogs-group")
                prod["containers"].append({"family": td.get("family"), "container": c.get("name"),
                                           "log_driver": lc.get("logDriver"), "log_group": lg})
                if lg and lc.get("logDriver") == "awslogs":
                    delivering.add(lg)
    read("log-delivery", read_ecs)

    iam = boto3.client("iam", region_name=region)

    def can_put_logs(profile_arn):
        """Inline policies AND attached ones. Terraform never reports a policy
        attached outside your code. The console attaches
        CloudWatchAgentServerPolicy, which no inline read will ever show."""
        docs = []
        for role in iam.get_instance_profile(
                InstanceProfileName=profile_arn.rsplit("/", 1)[-1])["InstanceProfile"]["Roles"]:
            rn = role["RoleName"]
            for pol in pages(iam, "list_role_policies", "PolicyNames", RoleName=rn):
                docs.append(iam.get_role_policy(RoleName=rn, PolicyName=pol)["PolicyDocument"])
            for pol in pages(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=rn):
                v = iam.get_policy(PolicyArn=pol["PolicyArn"])["Policy"]["DefaultVersionId"]
                docs.append(iam.get_policy_version(PolicyArn=pol["PolicyArn"], VersionId=v)["PolicyVersion"]["Document"])
        return allows_put_logs(docs)

    def read_ec2():
        ec2 = boto3.client("ec2", region_name=region)
        for res in pages(ec2, "describe_instances", "Reservations", Filters=[
                {"Name": "instance-state-name", "Values": ["running"]}]):
            for inst in res.get("Instances", []):
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                if tags.get("Project") != project and prefix not in tags.get("Name", ""):
                    continue
                rec = {"id": inst["InstanceId"], "can_put_logs": None, "streams_seen": False}
                prof = (inst.get("IamInstanceProfile") or {}).get("Arn", "")

                def role(rec=rec, prof=prof):
                    rec["can_put_logs"] = bool(prof) and can_put_logs(prof)
                read("log-delivery", role)
                # Has anything actually arrived from this instance? The agent names
                # its stream after the instance, in whichever group it was given.
                for g in mine:
                    if logs.describe_log_streams(logGroupName=g, logStreamNamePrefix=rec["id"],
                                                 limit=1).get("logStreams"):
                        rec["streams_seen"] = True
                        delivering.add(g)
                prod["ec2"].append(rec)
    if groups_read:
        read("log-delivery", read_ec2)

    def read_app_group():                              # emit.py and your own API write here
        for g in mine:
            if g.endswith("/app") and logs.describe_log_streams(logGroupName=g, limit=1).get("logStreams"):
                delivering.add(g)
    read("log-delivery", read_app_group)

    snap["delivering_log_groups"] = sorted(delivering)
    if groups_read and not mine and not snap["metric_filters"]:
        snap["nothing_named"] = prefix
    return snap


# ---------------------------------------------------------------------------
# REPORT + CLI
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# LAB CONSOLE MAP  (added), ties this CLI run to its card in the HWZ Lab
# Console, so terminal output and the dashboard are provably the same story.
#   findings (rc=1) -> the red card;   clean (rc=0) -> the green card.
# ---------------------------------------------------------------------------
_CONSOLE_CARD = 'Observability & Detection'
_CONSOLE_META = 'Chapter 10 · Pillar: Cloud'
_CONSOLE_WEAK = 'BLIND'
_CONSOLE_HARD = 'WIRED'
_CONSOLE_UNIT = 'gap(s)'
_CONSOLE_WLINE = 'the SOC is blind: it happens and no one is paged'
_CONSOLE_HLINE = 'every surface alarms'


def console_map(rc, n):
    # Windows writes a redirected file as cp1252, which has no box characters.
    try:
        rule = "  " + "─" * 62
        rule.encode(getattr(sys.stdout, "encoding", None) or "utf-8")
    except UnicodeEncodeError:
        rule = "  " + "-" * 62
    print()
    print(rule)
    print("  LAB CONSOLE MAP: what you just saw, on the chart")
    print(rule)
    print(f"  Card   : {_CONSOLE_CARD}   ({_CONSOLE_META})")
    if rc == 0:
        print(f'  State  : HARDENED  · green   Console verdict: "{_CONSOLE_HARD}"')
        print(f"  Match  : {_CONSOLE_HLINE}, exactly what the green card shows.")
    elif rc == 2:
        print("  State  : NOT PROVEN  amber   Console verdict: \"INCOMPLETE\"")
        print("  Match  : part of the chain could not be checked, so no card is earned yet.")
    else:
        print(f'  State  : WEAK      · red     Console verdict: "{_CONSOLE_WEAK}"')
        print(f"  Match  : {n} {_CONSOLE_UNIT}, {_CONSOLE_WLINE},")
        print("           which is what the red card shows.")
    print(f'  Chart  : flip the "{_CONSOLE_CARD}" card in the Lab Console for the same result.')
    print(rule)


def report(findings, snap=None):
    rc = _report(findings, snap or {})
    console_map(rc, len(findings))
    return rc


def _report(findings, snap):
    if snap.get("nothing_named"):
        print(f"Nothing named '{snap['nothing_named']}' was found in {snap.get('region')}. "
              "Deploy the lab first, or check --project and --region.\n")
    skipped = not_checked(snap)
    for surface, why in skipped:
        print(f"NOT CHECKED: {surface}, {why}")
    if skipped:
        print()
    if not findings and skipped:
        print("INCOMPLETE. No gaps in what was read, but this is not a PASS.")
        return 2
    if not findings:
        print("PASS. Detection is wired. If it happens, you will see it.")
        return 0
    print(f"BLIND. {len(findings)} gap(s):\n")
    for sev, svc, res, msg in findings:
        print(f"  [{sev:6}] {svc:12} {res:20} {msg}")
    highs = sum(1 for f in findings if f[0] == "HIGH")
    print(f"\n{highs} HIGH severity. Close these first, then re-run. Detection is "
          f"half the job; right now you are doing the other half in the dark.")
    print("Fix it in Terraform: terraform apply. A finding that stays was made outside your")
    print("code. python3 ../tools/drift.py names it and brings it back in.")
    return 1


def selftest():
    here = os.path.dirname(__file__)
    ok = True
    with open(os.path.join(here, "fixtures", "blind.json")) as fh:
        blind = run_checks(json.load(fh))
    with open(os.path.join(here, "fixtures", "wired.json")) as fh:
        wired = run_checks(json.load(fh))
    print(f"selftest: blind fixture -> {len(blind)} gaps (expected > 0)")
    print(f"selftest: wired fixture -> {len(wired)} gaps (expected 0)")
    if len(blind) == 0:
        print("  ! blind fixture produced no gaps, checks are broken"); ok = False
    if len(wired) != 0:
        print("  ! wired fixture produced gaps, checks are too strict:"); ok = False
        for x in wired:
            print("     ", x)
    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(
        description="hwz-detect: prove the account is blind, then prove it can see")
    ap.add_argument("--project", default="hwz", help="Project / name prefix to scope the read")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--snapshot", help="Judge a saved snapshot JSON instead of live AWS")
    ap.add_argument("--selftest", action="store_true", help="Run checks against fixtures, no AWS")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if a.selftest:
        sys.exit(selftest())
    if a.snapshot:
        with open(a.snapshot) as fh:
            snap = json.load(fh)
    else:
        try:
            snap = collect_live(a.project, a.region)
        except ImportError:
            print("INCOMPLETE. This needs boto3:  pip install boto3")
            sys.exit(2)
        except Exception as exc:
            if not type(exc).__module__.startswith("botocore"):
                raise
            print(f"INCOMPLETE. AWS could not be read ({type(exc).__name__}: {exc})\n"
                  "Check your session with `aws sts get-caller-identity`, and --region.")
            sys.exit(2)
    sys.exit(report(run_checks(snap), snap))


if __name__ == "__main__":
    main()
