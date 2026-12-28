# Already have the course code? Get version 2026.12.4

**Expect new findings.** A lab that got a `PASS` before can fail the scan now. The scanners read more than they did, and what they show is real. The fix is always in Terraform: apply your code again, or change the code and apply that.

New in this version:

- **Drift is a failed check.** You build these labs with Terraform only. `tools/drift.py` says `IN SYNC` when AWS matches your code and `DRIFT` when it doesn't. It finds what `terraform plan` never shows, like a policy attached to a role outside your code.
- **Module 1:** the scan reads attached policies, IPv6 rules, every security group in the lab's VPC, stopped trails and failing flow logs. `fix.py` is now an incident drill. You harden with `terraform apply`.
- **Module 3:** `detect.py` tests what each rule, filter and alarm really matches. This module now needs Terraform 1.7 or newer. `terraform version` shows yours.
- **Module 6:** the kill switch is a Terraform variable. `HARDEN.md` has the two commands.
- **Module 7:** the gate reads real plans, and the app scanner finds insecure lines it used to pass.

If you skipped version 2026.12.3, do this before you start the Widget Store lab again. That version fixed:

- **Widget Store (Project 5):** while the weak store was running, any website open in your browser could run commands on your computer. It now refuses requests that another website sends. Starting `weak/app.py` by hand now runs it on your computer only. Before, that opened it to everyone on your network. Every attack in the lab still works.
- **The secret check:** on Mac and Linux it never ran. Step 3 turns it on and shows it working.
- **Modules 4, 5 and 6:** `fix.py` changed nothing in AWS, and the scan still said PASS. The scan now reads your AWS account and says `INCOMPLETE` when it has nothing to read. `fix.py` now runs the hardened `terraform apply`.
- **Module 3:** `detect.py` passed a CloudTrail trail that had been stopped. A stopped trail, or one it can't check, is now a HIGH finding.
- **Capstone:** a `terraform apply` that failed part way could still scan as PASS. Now it can't.

It also has the Module 1 scanner fix from version 2026.12.2: the scan reads both formats CloudTrail stores its settings in, and never says PASS when a service had nothing to check. The lab trail comes from Terraform. A trail in the other format was made outside the code, which is drift.

These steps keep your work. Your Terraform settings, your state files and anything you deployed stay as they are. If you edited a script that changes, your edit is saved in git first.

## 1. Stop the Widget Store lab

Skip this if it isn't running. The old copy stays open to other websites until you stop it.

Open a new window. It starts in your home folder. If you cloned the course somewhere else, change the first line to that folder.

Windows (PowerShell):

```powershell
cd $HOME\hwz-cloud-foundation\module-07-vibe-coding\widget-store
.\start-lab.ps1 -Stop
```

Mac (Terminal):

```bash
cd ~/hwz-cloud-foundation/module-07-vibe-coding/widget-store
bash start-lab.sh --stop
```

If you started a store by hand, press Ctrl+C in its window.

## 2. Get the new code

Windows (PowerShell):

```powershell
cd $HOME\hwz-cloud-foundation
git stash push -m "my edits before 2026.12.4" -- .githooks "module-0*/scan/*" "module-0*/fix/*" "module-0*/detect/*" "module-0*/guard/*" "module-0*/attack/*" "module-0*/visual/*"
git pull --no-rebase --no-edit
```

Mac (Terminal):

```bash
cd ~/hwz-cloud-foundation
git stash push -m "my edits before 2026.12.4" -- .githooks "module-0*/scan/*" "module-0*/fix/*" "module-0*/detect/*" "module-0*/guard/*" "module-0*/attack/*" "module-0*/visual/*"
git pull --no-rebase --no-edit
```

`No local changes to save` is fine. It means you never edited those files.

You can start the Widget Store lab again now. Did you download the Project 5 zip from the Lab? Delete that copy and use this folder.

## 3. Turn on the secret check and see it work

The check stops a commit that holds a password or a key.

On Mac and Linux, run the `chmod` line too. It marks the check as runnable, because Git skips one that isn't.

Windows (PowerShell):

```powershell
git config core.hooksPath .githooks
Set-Content leak-test.txt ("AKIA" + "ABCDEFGHIJKLMNOP")
git add leak-test.txt
git commit -m "leak test"
git rm -q -f leak-test.txt
```

Mac (Terminal):

```bash
git config core.hooksPath .githooks
chmod +x .githooks/pre-commit
echo AKIA"ABCDEFGHIJKLMNOP" > leak-test.txt
git add leak-test.txt
git commit -m "leak test"
git rm -q -f leak-test.txt
```

The key is made up. You should see:

```
BLOCKED: possible secret in leak-test.txt
```

If you see `1 file changed` instead, the check is off and the test got committed. This takes that one commit back and keeps your other work. Then run step 3 again.

```
git reset --soft HEAD~1
```

## 4. Check the scanners, no AWS needed

Windows (PowerShell):

```powershell
python module-01-cloud-foundation/scan/scan.py --selftest
python module-03-observability-detection/detect/detect.py --selftest
python module-04-llm-security/scan/scan.py --selftest
python module-05-ai-apis-mcp/scan/scan.py --selftest
python module-06-agentic-ai/scan/scan.py --selftest
python tools/drift.py --selftest
```

Mac (Terminal):

```bash
python3 module-01-cloud-foundation/scan/scan.py --selftest
python3 module-03-observability-detection/detect/detect.py --selftest
python3 module-04-llm-security/scan/scan.py --selftest
python3 module-05-ai-apis-mcp/scan/scan.py --selftest
python3 module-06-agentic-ai/scan/scan.py --selftest
python3 tools/drift.py --selftest
```

Each one ends with `selftest: PASS`.

## 5. Scan your account again

If you ever ran `fix.py` in Module 4, 5 or 6, that PASS was not real. The old script wrote a file and changed nothing in AWS. Scan again, even if you passed before.

Sign in to AWS the way you did for Chapter 8. Use your own project name and region if you changed them. This is Module 4. For the others, change the folder in the scan line.

Windows (PowerShell):

```powershell
.venv\Scripts\Activate.ps1
python module-04-llm-security/scan/scan.py --project hwz --region us-east-1
```

Mac (Terminal):

```bash
source .venv/bin/activate
python3 module-04-llm-security/scan/scan.py --project hwz --region us-east-1
```

| You see | What it means | What to do |
|---|---|---|
| `NAKED` or `FAIL` | It found real holes. | Fix them, then scan again. |
| `INCOMPLETE` | Something could not be read: nothing deployed, not signed in, or the wrong project or region. | Read the reason it prints. It is not a pass. |
| `PASS` | The lines marked AWS were read from your account. The lines marked LAB are flags in a local file. | Save the output for your portfolio. |

**A stack from Module 4, 5 or 6 is still up?** The scan can't give you a `PASS` until you run `terraform apply` once more in that module's `foundation` folder, with the same tfvars file as before. The new scan checks which account, region and stack it is reading.

**Module 3:** scan again with `module-03-observability-detection/detect/detect.py` in the scan line.

**A finding you didn't have before?** Check for drift. Go to the folder of the module you deployed, and use the tfvars file you last applied:

Windows (PowerShell):

```
cd module-01-cloud-foundation
python ..\tools\drift.py --var-file hardened.tfvars
```

Mac (Terminal):

```
cd module-01-cloud-foundation
python3 ../tools/drift.py --var-file hardened.tfvars
```

`IN SYNC` means AWS is what your code says, so the hole is in the code: apply `hardened.tfvars`. `DRIFT` lists what was changed outside Terraform and prints the next step. Build and repair the labs with Terraform only. The AWS console is for looking.

**Capstone:** if an apply ever stopped with an error, run it again until it says `Apply complete!`, then scan again.

**Module 4 costs money while it is up.** The hardened apply, and now `fix.py`, create a web ACL that bills until you destroy it. Finish every session with this, in the module's `foundation` folder:

```
terraform destroy -var-file=hardened.tfvars
```

If you never hardened that stack, use `baseline.tfvars` in place of `hardened.tfvars`.

## If something stops you

**"Your local changes would be overwritten":** you edited another file that this version changes. Git lists it. Save that file the same way, then pull again. For example:

```
git stash push -m "my other edits" -- module-04-llm-security/README.md
git pull --no-rebase --no-edit
```

**"CONFLICT" in a file:** you committed your own edit. Take the course version. Your commit stays in your history. For the Module 1 scanner:

```
git checkout --theirs -- module-01-cloud-foundation/scan/scan.py
git add module-01-cloud-foundation/scan/scan.py
git commit --no-edit
```

**You want to see your old edit:** the first command lists what you saved, newest first, starting at 0. The second prints one. Neither changes anything.

```
git stash list
git stash show -p 0
```

**You downloaded a ZIP and have no git:** download the repo again into a new folder. If you still have a lab deployed, destroy it from the old folder first, with the tfvars file you used. The state of what you deployed is in that folder, and the new copy can't see it. Then work from the new folder.
