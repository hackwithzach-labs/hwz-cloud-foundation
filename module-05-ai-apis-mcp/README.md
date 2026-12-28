# Module 5: AI APIs and MCP (Pillar 2): tools, MCP, and the confused deputy

The code behind **Chapter 12**. Give a model tools through an MCP server, deploy
it with no locks, and watch it delete an account on a stranger's say-so, get
talked into fetching the cloud metadata endpoint, and answer any caller, then
lock every door.

```
scan/scan.py          hwz-scan for the tool layer: 5 gaps unlocked, PASS locked
guard/toolguard.py    tool-call guardrail (call + result), offline --selftest
attack/toolattack.py  mock-safe tool-abuse harness: 5/5 -> 0/5 guarded
fix/fix.py            hwz-harden: runs the hardened apply on your stack
foundation/           Terraform: per-tool least-privilege roles + the 5 flags
  modules/tools/      scoped roles (least priv) vs one broad shared role (weak)
  baseline.tfvars     all five locks off
  hardened.tfvars     all five on
TEACH.md HARDEN.md HOMEWORK.md LESSON.md   the chapter, the control map, the work
```

## The loop

Run every command from this module's folder. The quotes around the var-file
argument matter in PowerShell. On Windows, type `python` if `python3` is not found.

```
terraform -chdir=foundation init              # first time only
terraform -chdir=foundation apply "-var-file=baseline.tfvars"    # deploy unlocked
python3 scan/scan.py                          # 5 gaps
python3 attack/toolattack.py                  # 5/5 abuses succeed
python3 fix/fix.py                            # harden (runs the hardened apply for you)
python3 scan/scan.py                          # PASS
python3 attack/toolattack.py --guarded        # 0/5
python3 guard/toolguard.py --selftest         # 18 blocked / 20 allowed / 8 caught
```

## Tear it down and prove it stopped

```
terraform -chdir=foundation destroy "-var-file=hardened.tfvars"

aws iam list-roles --query "Roles[?starts_with(RoleName, 'hwz')].RoleName" --output text
aws ec2 describe-vpc-endpoints --filters "Name=tag:Project,Values=hwz" --query "VpcEndpoints[].VpcEndpointId" --output text
```

Both must print nothing. The Bedrock endpoint bills by the hour until it is gone.

## What the scanner reads, and what PASS means

`scan/scan.py` prints where each answer came from.

- **AWS**: read from your account with your own credentials. Every tool role
  with its inline and attached policies, and every way out of the VPC.
- **LAB**: MCP auth, the allowlist and the tool-call guardrail. No AWS API can
  show these, so the scanner takes the flag from your last `terraform apply` and
  runs `toolguard.py` against this module's own attacks. PASS means the flag is
  on and the lab's guard holds. It does not mean a guard is wrapped around your
  own app: that part is yours to build.

Exit codes: 0 PASS, 1 gaps, 2 **INCOMPLETE**. INCOMPLETE means something could not
be checked: nothing deployed, wrong `--project` or `--region`, no credentials, a
permission denied, or a posture file that no longer matches the stack. It is
never a pass, and the line next to each control says what to do.

`fix/fix.py` runs the hardened `terraform apply` on the stack you have up, after
Terraform's own yes or no question. With nothing deployed it changes nothing and
says so.

This lab deploys no MCP server and no tool. `visual/app.py` serves a mock MCP
endpoint at `http://127.0.0.1:5112/mcp` that follows your flag.

## What gets hardened, and where

See **HARDEN.md** for the full control-by-control map. In short: authenticate the
MCP server and keep it private, give every tool its own least-privilege role,
allowlist + schema-check tool calls, lock egress to kill SSRF, keep secrets in
Secrets Manager, and extend the Chapter 11 guardrail to vet both the tool call
and its result. Every attack attempt is logged to `attack/attempts.log`.

Runs offline against mock tools and a mock MCP by default, **attack only what
you own.**

© 2026 Vigilantia Technologies INC. "HackWithZach" and the HackWithZach logo are trademarks of Vigilantia Technologies INC.
