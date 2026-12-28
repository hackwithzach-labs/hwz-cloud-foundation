# Runbook: the four-step lab on real AWS

This is the loop every project and pillar in the program runs on. You deploy the
insecure stack, scan it to prove it insecure, fix it with a script, then run the
same scan again and watch it pass. Same four steps everywhere. `LESSON.md`
explains the code behind each step. Do it once here and you know the machinery.

Use an ISOLATED SANDBOX AWS account. Not production. Not your employer's.

## 0. One-time setup

These are macOS and Linux commands. On Windows follow `DEPLOY.md`, which has the
PowerShell version of every step. The `hwz-lab` login profile is made in Part 3
of `DEPLOY.md`.

```bash
cd ~
git clone https://github.com/hackwithzach-labs/hwz-cloud-foundation.git
cd ~/hwz-cloud-foundation/module-01-cloud-foundation
git config core.hooksPath .githooks
chmod +x ~/hwz-cloud-foundation/.githooks/pre-commit
python3 -m venv .venv && source .venv/bin/activate
pip install -r scan/requirements.txt
```

At the start of every session, in a new terminal:

```bash
cd ~/hwz-cloud-foundation/module-01-cloud-foundation
source .venv/bin/activate
export AWS_PROFILE=hwz-lab
aws sso login --profile hwz-lab
aws sts get-caller-identity          # confirm you are in the sandbox account
```

## 1. Build and release the WEAK stack

```bash
cd foundation
terraform init
terraform apply -var-file=baseline.tfvars -auto-approve
cd ..
```

It applies clean. That is the bar. Nothing missing, nothing broken, just wide open.

## 2. Prove it is insecure

```bash
python3 scan/scan.py --project hwz --region us-east-1
```

Expect a FAIL with 14 findings, 2 of them HIGH, and a non-zero exit code. Read every
one. Open the console and confirm the finding is real. This is the break step:
you are attacking your own build by looking at it the way an auditor would.

## 3. Harden it in Terraform

```bash
cd foundation
terraform plan -var-file=hardened.tfvars     # read this. the diff is the lesson
terraform apply -var-file=hardened.tfvars
cd ..
```

Read `HARDEN.md` next to the plan. Every changed line is one flag and the resource
it drives.

## 4. Prove it is secure (same scan as step 2)

```bash
python3 scan/scan.py --project hwz --region us-east-1
```

Expect PASS, zero findings, exit code 0. Same scanner, same account, opposite
result. The delta between step 2 and step 4 is the security lesson, made real.

The first line of every scan says how many of each thing it read. If it says
`NOT CHECKED` and `INCOMPLETE` (exit code 2), the scan found nothing to judge for
some services. That is not a PASS. Deploy the stack from step 1, or check
`--project` and `--region`. The scan reads what is tagged `Project=<project>`,
plus roles and trails with the project in their name.

## 5. Check for drift

```bash
python3 ../tools/drift.py
```

Expect `IN SYNC. AWS matches your Terraform.` Anything changed outside Terraform is
drift, and it says `DRIFT` with exit code 1. It runs `terraform plan`, which sees
what changed in the things Terraform built. Then it looks for what `plan` never
shows: policies on your roles, and security groups, instances and flow logs in your
VPC, that no code describes.

The way back is always Terraform. Apply your code again, or change the code, have it
reviewed, and apply that. For something Terraform does not know, run the check with
`--adopt`. It writes the import blocks to `foundation/adopt.tf` and prints the steps.

## 6. The incident drill: fix it live, then make the code match

The remediation script changes the live account directly. That is for an incident,
when there is no time for a review. It leaves your code behind, so the incident is
over when `drift.py` says IN SYNC, not when the scan passes. Start from the weak stack:

```bash
cd foundation && terraform apply -var-file=baseline.tfvars && cd ..

# get the foundation KMS key ARN for the encryption fixes
KEY=$(cd foundation && terraform output -raw kms_key_arn)

python3 fix/fix.py --project hwz --region us-east-1                      # dry run: see the plan
python3 fix/fix.py --project hwz --region us-east-1 --kms-key-arn "$KEY" --commit
python3 scan/scan.py --project hwz --region us-east-1                    # PASS
python3 ../tools/drift.py                                                # DRIFT
```

The dry run prints every remediation and the exact AWS API call it makes, and
changes nothing. Read it. Then `--commit` applies the fixes. It is idempotent, so
running it again is safe. `LESSON.md` explains how the script works.

The scan passes and the drift check does not. Your state never heard of the flow log
the script made. Bring it into the code, then apply the profile that matches:

```bash
python3 ../tools/drift.py --adopt            # writes foundation/adopt.tf
cat foundation/adopt.tf                      # read it before you apply it
cd foundation && terraform apply -var-file=hardened.tfvars && rm adopt.tf && cd ..
python3 ../tools/drift.py                    # IN SYNC. The incident is over
```

If you changed `project` or `environment` in your tfvars, pass both to the fix script
together: `--project my --name-prefix my-test`. The name prefix is
`<project>-<environment>`. The script defaults to `<project>-lab`, which is what the
stock tfvars produce, and it uses that prefix to scope the least-privilege IAM policy
and to find the flow-logs role. A wrong prefix means a policy scoped to buckets you do
not own.

## 7. Tear it down

`destroy` can't remove what the state never knew about, so check for drift first:

```bash
python3 ../tools/drift.py                    # IN SYNC, or fix that first
cd foundation && terraform destroy -var-file=hardened.tfvars && cd ..
```

Always destroy when you finish a session. A lab left running is a bill and a risk.

## Offline check (no AWS, no cost)

You can prove the scanner logic itself any time, with no account:

```bash
python3 scan/scan.py --selftest    # checks catch the insecure fixture, pass the secure one
python3 fix/fix.py  --selftest     # proves the fix closes every finding the scan reports
```

The scanner selftest runs the checks against a known-insecure and a known-secure
fixture, tries both formats a CloudTrail trail can use for data events, and
confirms an account with nothing to check never gets a PASS. The fix selftest
does four things: it confirms the scanner finds nothing after the fix, it checks
that every remediation the dry run promises is backed by a real AWS call, and it
runs the IAM wildcard rewrite and the trail data event fix against fake clients
to prove those calls do what they claim. All four run offline.

The second check earns its place. A remediation was once planned and never
performed: the dry run listed the wildcard fix, `--commit` silently skipped it,
and `scan.py` kept reporting the same HIGH finding however many times you ran
the fix. Nothing in the repo caught it, because the old selftest cleared the
flag by hand instead of asking whether any code cleared it. A plan is not a fix,
and a test that checks the plan against itself proves nothing.

---

Build it. Release it. Break it. Harden it.

(C) 2026 Vigilantia Technologies INC. All rights reserved. "HackWithZach" and the HackWithZach logo are trademarks of Vigilantia Technologies INC.
