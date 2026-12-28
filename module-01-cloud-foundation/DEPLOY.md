# Full deployment walkthrough

This is the complete, start-to-finish guide to deploying the cloud foundation, proving it insecure, fixing it, proving it secure, and tearing it down. It assumes you have never done this before. Follow it in order. Everything runs in an isolated sandbox AWS account and, if you tear down the same day, costs pennies.

Read `DISCLAIMER.md` before you begin. Use a sandbox account you own, never production and never your employer's.

One note on the console. Parts 1 to 3 use the AWS web console to create the account, set a budget alarm, and mint your first credential. That is the one-time bootstrap you cannot avoid, because a command line has no credentials until you make the first one. From Part 4 onward, every resource is code and every action is a command. We never build infrastructure by clicking. Chapter 8 explains why in full.

## Part 0: what you will spend

Almost everything here is free: the VPC, subnets, security group, and route tables cost nothing. The S3 buckets and CloudWatch logs are pennies at this scale. The standing charges are the KMS key, about one dollar per month, and the Secrets Manager secret, about forty cents per month, both prorated by the hour. If you deploy and destroy in the same session you will spend a few cents. Set a budget alert in Part 1 so there are no surprises.

## Part 1: the AWS sandbox account

1. Create or choose an isolated AWS account. Do not use an account that holds anything real. If it is a new account on AWS's Free plan, know this first: Part 3 turns on IAM Identity Center, which creates an AWS Organization, and AWS then moves the account to the Paid plan and your free credits expire immediately. From that moment the lab bills your card, so set the budget in step 2 and tear down every session. Source: https://docs.aws.amazon.com/singlesignon/latest/userguide/enable-identity-center.html
2. Set a billing alarm so you are warned if anything runs longer than you expect. In the console, go to Billing and Cost Management, then Budgets, and create a small monthly budget (for example five dollars) with an email alert. This is good hygiene and takes two minutes.
3. Decide your region. This guide uses `us-east-1`, which matches the defaults. If you use another region, change `region` in both `baseline.tfvars` and `hardened.tfvars`, add a line to both that names two zones in it (for example `azs = ["us-west-2a", "us-west-2b"]`), and pass the same `--region` to `scan.py` and `fix.py`. Without the `azs` line the subnets still ask for `us-east-1a` and the apply fails.

## Part 2: install the tools

You need three tools: the AWS CLI, Terraform, and Python 3.

On Windows (PowerShell), the simplest path is winget:

```powershell
winget install --id Amazon.AWSCLI
winget install --id HashiCorp.Terraform
winget install --id Python.Python.3.12
```

On macOS with Homebrew:

```bash
brew tap hashicorp/tap
brew install hashicorp/tap/terraform
brew install awscli python3
```

On Linux, use your package manager for the AWS CLI and Python, and install Terraform from HashiCorp's apt or yum repository.

Verify all three, and confirm Terraform is 1.5 or newer:

```powershell
aws --version
terraform version
python --version      # macOS and Linux: python3 --version
```

Close the terminal and open a new one if a command is not found right after its install.

## Part 3: give the CLI short-lived credentials, without storing a secret

Terraform and the scripts act as you, using the credentials your CLI holds. We do NOT store a long-lived credential to do this. Writing an access key to `~/.aws/credentials` is exactly `T1552.001`, credentials in files, the technique this whole foundation defends against, so we use AWS IAM Identity Center with short-lived login instead: you log in once per session, the credentials expire in hours, and nothing secret lands on disk.

1. In the sandbox account console, open IAM Identity Center and enable it. On a fresh standalone account this also creates an AWS Organization with this account as its management account, which is fine for a lab. Create a user for yourself, create a permission set (`AdministratorAccess` for this disposable lab), and assign your user to the account with that permission set. Copy the AWS access portal "start URL" from the dashboard.

2. Configure the CLI for SSO, once. This writes only the portal URL, region, and role name to `~/.aws/config`, no secret:

```powershell
aws configure sso
# SSO session name:             hwz
# SSO start URL:                paste the portal URL
# SSO region:                   the region you enabled Identity Center in
# SSO registration scopes:      press Enter
# your browser opens: approve, then pick the account and AdministratorAccess
# Default client Region:        us-east-1
# CLI default output format:    json
# Profile name:                 hwz-lab
```

3. Log in at the start of each session, and point everything at the profile:

```powershell
aws sso login --profile hwz-lab
$env:AWS_PROFILE = "hwz-lab"      # macOS/Linux: export AWS_PROFILE=hwz-lab
```

`aws sso login` opens your browser; approve it and the CLI caches a short-lived token that expires on its own. Terraform, boto3, and the scanner all read this profile natively.

4. Confirm you are pointed at the right account. This should print the sandbox account ID:

```powershell
aws sts get-caller-identity
```

Look at the `Account` field and make sure it is the sandbox, not somewhere real. This one check prevents almost every bad-day scenario. If a command later fails with an expired-token error, that is the design working; run `aws sso login --profile hwz-lab` again.

## Part 4: get the repository and set up Python

1. If you have not already, clone the repo into your home folder and move into this module:

```powershell
cd ~
git clone https://github.com/hackwithzach-labs/hwz-cloud-foundation.git
cd ~/hwz-cloud-foundation/module-01-cloud-foundation
```

2. Turn on the secret-scanning hook and set up a Python environment for the scripts:

```powershell
git config core.hooksPath .githooks
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r scan\requirements.txt
```

Git reads `core.hooksPath` from the top of the repository, so the value is `.githooks` from any folder. On macOS and Linux, Git skips a hook file that is not executable, so run these instead:

```bash
git config core.hooksPath .githooks
chmod +x ~/hwz-cloud-foundation/.githooks/pre-commit
python3 -m venv .venv && source .venv/bin/activate
pip install -r scan/requirements.txt
```

3. Prove the scripts are sound before touching AWS. Both selftests run offline:

```powershell
python scan\scan.py --selftest
python fix\fix.py --selftest
```

You should see both report PASS. The fix selftest proving zero findings is your guarantee that the remediation closes exactly what the scan flags.

Every new terminal starts in your home folder without the profile and without the Python environment. At the start of each later session run this first, then carry on from the part you stopped at:

```powershell
cd ~/hwz-cloud-foundation/module-01-cloud-foundation
.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
$env:AWS_PROFILE = "hwz-lab"          # macOS/Linux: export AWS_PROFILE=hwz-lab
aws sso login --profile hwz-lab
aws sts get-caller-identity
```

## Part 5: Step 1, deploy the insecure stack

```powershell
cd foundation
terraform init
terraform plan "-var-file=baseline.tfvars"
terraform apply "-var-file=baseline.tfvars"
```

The quotes around the var-file argument matter on Windows. PowerShell cuts an unquoted argument that starts with a hyphen at its first period, so `-var-file=baseline.tfvars` arrives as two arguments and Terraform reports too many command line arguments. Quoting it keeps it whole. The same applies to every var-file argument in this guide.

`init` downloads the AWS provider. `plan` shows you everything it will create; read it. `apply` builds it, and asks you to type `yes` to confirm. It should finish with `Apply complete` and a list of outputs including the VPC id, the data bucket name, and the KMS key ARN. If it applied with no errors, Step 1 is done. The stack is live and wide open on purpose.

## Part 6: Step 2, scan and prove it insecure

```powershell
cd ..
python scan\scan.py --project hwz --region us-east-1
```

Expect a FAIL with 14 findings, 2 of them HIGH, and a non-zero exit code. Read every line. Each one names a real weakness and the risk it creates. Open the AWS console and confirm one or two of them with your own eyes, for example that versioning is off on the data bucket or that the endpoint security group allows 443 from `0.0.0.0/0`. You will not see findings for default encryption or Block Public Access: since 2023 AWS turns both on for every new bucket. This is the break step. You are auditing your own build.

## Part 7: Step 3, harden it in Terraform

```powershell
terraform -chdir=foundation plan "-var-file=hardened.tfvars"
terraform -chdir=foundation apply "-var-file=hardened.tfvars"
```

Read the plan before you apply. Every changed line is one flag and the resource it drives, and `HARDEN.md` explains each one.

## Part 8: Step 4, prove it secure

Run the same scanner again:

```powershell
python scan\scan.py --project hwz --region us-east-1
```

Expect PASS, zero findings, exit code 0. Same tool, same account, opposite result. The difference between Part 6 and Part 8 is the entire lesson.

If you see `NOT CHECKED` and `INCOMPLETE` instead, the scan found nothing to judge for some services. That is not a PASS. Deploy the stack from Part 5, or check `--project` and `--region`.

Then check that AWS is what your code says:

```powershell
python ..\tools\drift.py
```

Expect `IN SYNC. AWS matches your Terraform.` Anything changed outside Terraform is drift, and it says `DRIFT`. The way back is always Terraform: apply your code again, or change the code, have it reviewed, and apply that. For something Terraform does not know, add `--adopt`. It writes the import blocks to `foundation\adopt.tf` and prints the steps.

## The incident drill: fix it live, then make the code match

The fix script changes the live account directly. That is for an incident, when there is no time for a review. It leaves your code behind, so the incident is over when the drift check says IN SYNC, not when the scan passes. Go back to the weak stack, then capture the KMS key ARN that the encryption fixes need:

```powershell
terraform -chdir=foundation apply "-var-file=baseline.tfvars"
$KEY = terraform -chdir=foundation output -raw kms_key_arn

python fix\fix.py --project hwz --region us-east-1
python fix\fix.py --project hwz --region us-east-1 --kms-key-arn $KEY --commit
python scan\scan.py --project hwz --region us-east-1     # PASS
python ..\tools\drift.py                                # DRIFT
```

The first `fix.py` run is a dry run: it prints every remediation and the exact AWS API call it will make, and changes nothing. Read it. The `--commit` run applies the fixes. It is idempotent, so running it twice is safe. `LESSON.md` explains how each fix works.

The scan passes and the drift check does not. Your state never heard of the flow log the script made. Bring it into the code, then apply the profile that matches:

```powershell
python ..\tools\drift.py --adopt
Get-Content foundation\adopt.tf                         # read it before you apply it
terraform -chdir=foundation apply "-var-file=hardened.tfvars"
Remove-Item foundation\adopt.tf
python ..\tools\drift.py                                # IN SYNC. The incident is over
```

## Part 9: tear it down

`destroy` can't remove what the state never knew about, so check for drift first.

```powershell
python ..\tools\drift.py                                # IN SYNC, or fix that first
$KEY = terraform -chdir=foundation output -raw kms_key_arn     # for the last check below
terraform -chdir=foundation destroy "-var-file=hardened.tfvars"
```

`destroy` asks you to type `yes`. When it finishes, the only thing left is the KMS key, which enters a seven-day pending-deletion window rather than vanishing instantly. That is normal and it stops billing. Everything else is gone.

Confirm nothing lingers. The first four must come back empty (nothing, or `[]`), the key must read `PendingDeletion`:

```powershell
aws ec2 describe-vpcs --filters "Name=tag:Project,Values=hwz" --query "Vpcs[].VpcId" --output text
aws ec2 describe-flow-logs --query "FlowLogs[].FlowLogId" --output text
aws cloudtrail list-trails --query "Trails[?contains(Name,'hwz')].Name" --output text
aws secretsmanager list-secrets --query "SecretList[?contains(Name,'hwz')].Name" --output text
aws kms describe-key --key-id $KEY --query "KeyMetadata.KeyState" --output text
aws s3 ls     # no bucket whose name starts with hwz-lab
```

In the console, check that the VPC, the buckets, and the CloudTrail trail are gone too. A clean teardown is part of the discipline.

## Troubleshooting

If `aws sts get-caller-identity` fails, this terminal has no login. Run `aws sso login --profile hwz-lab`, then set the profile again with `$env:AWS_PROFILE = "hwz-lab"` (macOS/Linux: `export AWS_PROFILE=hwz-lab`). Do not run plain `aws configure`: it stores a long-lived key on disk, the exact thing Part 3 avoids.

If Terraform says no valid credential sources, confirm the CLI works first with the identity check above, and that your region matches.

If `apply` fails with an access-denied error, the IAM identity is missing a permission; in the sandbox, confirm it has `AdministratorAccess`.

If PowerShell refuses to run `Activate.ps1`, allow local scripts once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again.

If the scanner or fix script cannot find boto3, activate the virtual environment and re-run `pip install -r scan\requirements.txt`.

If `destroy` fails saying a bucket is not empty, the data and trail buckets use force-destroy so this should not happen, but if it does, run the drift check, then re-run destroy.

If a KMS-related error appears during the trail encryption fix, confirm you passed `--kms-key-arn` with the value from `terraform output`.

---

Build it. Release it. Break it. Harden it.

By Zach Marcy. Cybersecurity Architect and Mentor. 20+ years in IT, 6 in cybersecurity. I design and secure cloud environments that deploy and secure APIs and AI.

© 2026 Vigilantia Technologies INC. All rights reserved. "HackWithZach" and the HackWithZach logo are trademarks of Vigilantia Technologies INC.
