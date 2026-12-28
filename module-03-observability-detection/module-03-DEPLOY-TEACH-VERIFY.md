# Module-03: Observability & Detection :: DEPLOY · TEACH · VERIFY

**Chapter 10 · The SOC of the course.** Five phases, run in order, teardown always.
Every phase has three views telling one story: **terminal (CLI)** and **AWS Console (GUI)** and **Lab Console card at :5116**.

> Rebuilt 2026-08-07 from ch10 + the shipped module code (the original delivery
> never landed in the repo). This file lives in the module root and is the model
> runbook for modules 04 to 06.

---

## The one idea this module proves

Chapter 8 answered *"is the door locked?"* (posture, `hwz-scan`). This module answers
*"if someone walks through it anyway, will you ever know?"* (detection, `hwz-detect`).
A hardened account with no detection is a house with good locks and no alarm, and that
is precisely what you deploy first, on purpose. The whole SOC hangs off **one flag**:

| Profile | `detections_enabled` | State | Console verdict |
|---|---|---|---|
| `baseline.tfvars` | `false` | **BLIND**, hardened foundation, nothing watching | red card |
| `hardened.tfvars` | `true` | **WIRED**, full SOC on the same foundation | green card |

What the wired SOC is (teach this as three surfaces + one path):

1. **App layer**, CloudWatch metric filters on the app log group your Module-2 API
   writes to: `{ ($.status = 401) || ($.status = 403) }` (credential abuse) and
   `{ $.status = 429 }` (the cost cap firing). Each drives an alarm: 5+/min for
   401s ("one is a typo, five is someone trying"), first-hit for 429.
2. **Control plane**, EventBridge rules on CloudTrail management events. The trail
   delivers to S3 (for Athena history), *not* CloudWatch Logs, so you cannot
   metric-filter it, you match it on the default event bus instead. Three rules:
   `cloudtrail-tamper` (StopLogging/DeleteTrail/UpdateTrail, going blind is itself
   the loudest alarm), `sg-open-to-world`, `root-account-use`.
3. **Behavioral + posture**, GuardDuty (managed behavioral detection, findings routed
  to the alert path by a fourth EventBridge rule), AWS Config (recorder + 3 managed
   rules: public S3 read, root MFA, open SSH) and Security Hub CSPM (one prioritized view).

**One alert path:** every surface publishes to a single SNS topic
`hwz-lab-alerts`, with *your* email subscribed. An unconfirmed subscription is a
HIGH gap by design, an alert path that looks wired and delivers nothing is the
most dangerous kind.

---

## Before you start (every session)

```powershell
aws sso login                          # short-lived creds, nothing stored (rule 7)
aws sts get-caller-identity            # confirm: sandbox account, us-east-1 profile
```

Environment gotchas that already bit us, apply proactively:

- **Always** `terraform --% <args>` (the WinGet shim + PS 5.1 mangle flags otherwise).
- Every `cd` below starts from the folder you cloned the course into.
- boto3 lives in the Module-2 venv: `.\module-02-api-security\.venv\Scripts\Activate.ps1`
  (made in Module 2 with `python -m venv .venv` and `pip install -r app\requirements.txt`).
- Env vars one per line: `$env:HWZ_PROFILE="baseline"`, never the bash inline form.
- Stale git lock: run `Remove-Item .git\index.lock`.

Zero-cost warm-up (no AWS at all, proves the detector's logic before you trust it):

```powershell
cd module-03-observability-detection
python detect\detect.py --selftest
# selftest: blind fixture -> 13 gaps (expected > 0)
# selftest: wired fixture -> 0 gaps (expected 0)
# selftest: PASS
```

Teach it: `collect_live()` turns the account into a plain snapshot dict; `run_checks()`
judges the snapshot. Known-bad fixture must fail, known-good must pass, that is how
you trust any security tool before pointing it at something real.

**Cost note:** no NAT gateways, no idle compute. GuardDuty/Config bill by data
processed / configuration item, pennies at lab scale, and torn down in Phase 5.
Budget alarm assumed in place from Chapter 8 (alerts, not a hard stop).

---

## PHASE 1: Deploy BLIND

**Concept before commands:** the foundation comes up pinned hardened (you proved those
controls in Ch8; re-weakening them teaches nothing). The detection layer deploys as
*nothing at all*, every resource in `modules/detection` is gated on
`count = detections_enabled ? 1 : 0`, so with the flag false there is no topic, no
filter, no rule, no GuardDuty, no Config, no Security Hub CSPM. Weak by policy, never
broken by omission.

```powershell
cd foundation
terraform --% init
terraform --% apply -var-file=baseline.tfvars -auto-approve
```

- `init`, downloads the AWS provider (~> 6.0), wires the three module sources
  (`../../module-01-cloud-foundation/foundation`, `./modules/producers`, `./modules/detection`).
- `apply -var-file=baseline.tfvars`, expect **about 46 adds**: 39 foundation
  (VPC, KMS, IAM, S3, Secrets, CloudTrail, observability, the Ch8 set), 7 producers
  (the Lambda, the ECS task and their roles), and
  **zero resources whose address starts with `module.detection`**. Scroll the
  plan and say that sentence out loud on camera, it is the whole point.

**Healthy result:** `Apply complete!` with no errors. KMS/CloudTrail can need a few
seconds of settling; a transient dependency error on first apply means re-run the apply.

---

## PHASE 2: Prove you are blind (CLI + Console + attack)

### 2a. The detector says so

```powershell
cd ..
..\module-02-api-security\.venv\Scripts\Activate.ps1
python detect\detect.py --project hwz --region us-east-1
```

Expected: **`BLIND. 11 gap(s)`**, 6 of them HIGH, red LAB CONSOLE MAP banner, exit
code 1. Once `emit.py` or the Lambda has written a line, its log group is receiving
events with no filter on it, and that is one more HIGH for each.
The 11, in severity order, have the student explain each in one sentence:

| # | Sev | Surface | Gap |
|---|---|---|---|
| 1 | HIGH | cw-filter | `unauthorized-access`, 401/403 floods pass unseen |
| 2 | HIGH | cw-filter | `cost-cap-breach`, LLM06 pressure triggers no alarm |
| 3 | HIGH | eventbridge | `cloudtrail-tamper`, blinding the trail is unaudited |
| 4 | HIGH | sns | no alert topic, findings have nowhere to go |
| 5 | HIGH | guardduty | off, no behavioral baseline |
| 6 | HIGH | log-delivery | the container has no log driver, its output dies with it |
| 7 | MED | eventbridge | `sg-open-to-world`, re-opened door, no alert |
| 8 | MED | eventbridge | `root-account-use`, root used, nobody paged |
| 9 | MED | config | not recording, no posture history, no drift |
| 10 | MED | sec-hub | off, findings scattered across consoles |
| 11 | MED | log-delivery | nobody declared the Lambda's log group |

*(One more check, CloudTrail to S3 for Athena, PASSES even while blind, the hardened
foundation is already delivering. Detection is missing; evidence is not. That contrast
is the chapter.)*

### 2b. See the absence with your own eyes (Console, us-east-1, 8 screens)

Tool output is evidence; the interface is recognition. Weak-state walk:

1. **CloudWatch to Logs to Log groups to the `hwz-lab` app log group to Metric filters
   tab**: "There are no metric filters." The log is *right there*, full of data,
   and nothing reads it.
2. **CloudWatch to Alarms**: no `hwz-lab-*` alarms.
3. **EventBridge to Rules (default bus)**: no `hwz-lab-*` rules.
4. **SNS to Topics**: no `hwz-lab-alerts`.
5. **GuardDuty**: the *welcome/enable* marketing page. That page IS the finding.
6. **Config**: "Set up AWS Config", not recording.
7. **Security Hub CSPM**: the enable page.
8. **CloudTrail to Trails**: the foundation trail, logging ON, delivering to S3,
   the one detection-adjacent thing that already exists, and it is history, not alerting.

Screenshot each, they are the "before" half of every before/after pair in the book,
the course site, and the YouTube b-roll.

### 2c. Attack the blind account and read the silence (as in ch10)

The Module 2 API runs on your laptop and never writes to the cloud, so send the
same lines yourself, then open the app log group:

```powershell
python attack\emit.py
```

A wall of 401s, the 429 where the cap held, CloudTrail recording every management
call, everything logged, nothing told you. This is the first of the two log reviews.
Median real-world dwell time is measured in hundreds of hours, and every one of those
hours is an account exactly like this one.

Lab Console (:5116): the **Observability & Detection** card, red, "BLIND", same
story the terminal just told.

---

## PHASE 3: Harden: flip the flag, read the diff first

Put YOUR OWN email in the commands below. The confirmation link goes to that
inbox, and until it is clicked the alert path is a HIGH gap.

**Plan before apply, the diff IS the SOC.** One flag and an email change; every
filter, alarm, rule, detector, recorder, and the hub appear at once.

```powershell
cd foundation
terraform --% plan -var-file=hardened.tfvars -var alert_email=you@example.com
```

Read it out loud: **about 37 adds and 1 replace, nearly every address starting
`module.detection.`**, topic + policy + subscription, 6 metric filters (2 on each of
the 3 log groups), 2 alarms, 4 EventBridge rules
(3 control-plane + 1 GuardDuty-findings) + 4 targets, GuardDuty detector, the Config
set (bucket, role, recorder, channel, 3 rules), Security Hub CSPM, the SOC dashboard.
The rest is `module.producers`: two declared log groups and a new task definition.
Zero changes under `module.foundation`, hardened stays hardened. If the Lambda has
already run, one line reads `will be imported`: Terraform is taking over the log
group the Lambda service made.

```powershell
terraform --% apply -var-file=hardened.tfvars -var alert_email=you@example.com -auto-approve
```

**Then immediately: open the inbox and click the SNS confirmation link.**
Until you do, `hwz-detect` keeps reporting a HIGH gap, on purpose.

**Two errors this apply used to throw, and why they are gone.** Older copies of
the repo failed here with `CreateLogGroup ... AccessDeniedException: The
specified KMS key does not exist or is not allowed to be used` on the Lambda and
ECS log groups, then `PutMetricFilter ... ResourceNotFoundException: The
specified log group does not exist` on the filters. Both are teachable:

1. A log group encrypted with a customer managed key needs the key policy to
   name CloudWatch Logs (`logs.<region>.amazonaws.com`) as a principal. Root
   having admin on the key does not cover a service. This module pins
   `kms_allow_cloudwatch_logs = true` on the foundation, which adds that one
   statement, scoped to this account, this region and the `hwz-lab` log groups.
2. A metric filter can only attach to a log group that already exists, and
   Terraform only waits when it can see the dependency. The producers module
   now hands the detection layer the log group names read off the log group
   resources, so every filter waits for its group.

**If GuardDuty, Security Hub CSPM or Config is already on in this account**, this
apply stops with an "already" or "MaxNumberOfConfigurationRecordersExceeded" error,
because each of them exists once per account and region. Use a sandbox account
where they are off.

If you hit either error on an older copy: discard any local edits to those
files, pull the latest, and run the same apply again. Nothing from the failed
run needs cleaning up first.

---

## PHASE 4: Verify WIRED (CLI + Console + re-attack)

### 4a. The detector agrees

```powershell
cd ..
python detect\detect.py --project hwz --region us-east-1
# PASS. Detection is wired. If it happens, you will see it.
```

Green LAB CONSOLE MAP banner, exit 0. Flip the Lab Console card: green, "WIRED".

### 4b. The same 8 screens, present tense

Walk the same console paths from 2b and narrate what changed on screen: two metric
filters on each of three log groups; two OK alarms; four enabled rules each targeting
`hwz-lab-alerts`; the topic with one **Confirmed** subscription; GuardDuty showing a
detector (Findings empty, healthy); Config recording with 3 rules evaluating;
Security Hub CSPM aggregating; plus the `hwz-lab-soc` dashboard with both metrics graphed.

### 4c. Same attack, different ending

Run `python attack\emit.py` again; a filter only counts what arrives after it exists.
Within minutes: the unauthorized-access alarm goes ALARM and
emails you; the cost-cap alarm fires on the first 429; GuardDuty/Security Hub CSPM begin
their baseline. Second log review: evidence + an alert is detection; evidence alone
is an autopsy. *(Optional console demo: stop/start the trail once to watch
`cloudtrail-tamper` page you, the act of going blind is itself the loudest alarm.)*

---

## PHASE 5: Teardown (non-negotiable)

```powershell
cd foundation
terraform --% destroy -var-file=hardened.tfvars -var alert_email=you@example.com -auto-approve
```

Destroy with the profile you last applied. Expect foundation, producers and
detection destroyed together (about 82 resources). Then the console
sweep: CloudWatch (no groups/alarms/dashboard), EventBridge (no rules), SNS (no
topic), GuardDuty/Config/Security Hub CSPM back to their enable pages, S3 (no `hwz-lab-*`
buckets, Config bucket has `force_destroy = true`), EC2 (no stray ENIs).
Note actual cost after 24h for the chapter's cost claims.

Known snags: Security Hub CSPM sometimes needs a second destroy pass if findings arrived
during the session; SNS pending-confirmation subscriptions can't be deleted by API,
AWS deletes them after 48 hours (cost: zero).

If you stopped while blind and the Lambda had run, Terraform never knew about the
log group the Lambda service made, so destroy leaves it. Remove it:

```powershell
aws logs delete-log-group --log-group-name /aws/lambda/hwz-lab-emitter --region us-east-1
```

---

## What the student can now say

Posture is not detection. An account can pass every scan and still be blind. I can
watch an app log with metric filters, watch the control plane with EventBridge
because the trail delivers to S3 not CloudWatch, turn on the managed layer, funnel
everything to one confirmed alert path, and prove the whole thing with a detector
that splits collection from judgment and self-tests against known-bad and known-good.
Attack in silence, wire the SOC, attack again, get the page.

Build it. Release it. Break it. Harden it.

© 2026 Vigilantia Technologies INC. All rights reserved.
