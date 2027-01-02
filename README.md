<p align="center">
  <img src="assets/hackwithzachlogo.jpg" alt="HackWithZach" width="130">
</p>

<h1 align="center">Cloud and AI Security Engineer: From Zero to Hired</h1>
<p align="center">Cybersecurity Education That Gets You Hired, Promoted and Paid.</p>
<p align="center"><em>Build it. Release it. Break it. Harden it.</em></p>

---

> FULL COHORT MATERIAL. This repository is licensed to enrolled HackWithZach Full cohort members only. It is not part of the Light tier. Do not share, post, or redistribute it. See `LICENSE.md`.

## Community and the lab walkthroughs

Jump into the cohort Discord: https://hackwithzach.com/discord. Questions between calls, wins, and whatever we are on this week.

Every lab ships a plain-English walkthrough PDF in its `dist/` folder, each ending with an About page and the full disclaimer:

- The Capstone (Chapter 15): `module-08-capstone/dist/Capstone-Agentic-AI-Support-Walkthrough.pdf`
- The Widget Store (Chapter 14): `module-07-vibe-coding/widget-store/dist/Widget-Store-Security-Lab-Walkthrough.pdf`

---

## What this repo is

The complete build repository for the Cloud and AI Security Engineer program. You build the whole system yourself, one module at a time. You do not read about security here. You prove it with your own hands.

## The format of every project and pillar

Every project and pillar in this program, cloud and AI alike, follows the same four steps. This is the standard. Do not expect a finished secure system handed to you. You build the insecure one and fix it yourself.

1. Deploy the insecure stack. The code is explained, so you understand how it works and why it is insecure.
2. Run the scan script to identify the insecure structure. You can run it as many times as you want, and the code is explained so you understand exactly how it detects each problem.
3. Harden it in the code, never by hand in the console. In Modules 1, 3, 4, 5, 6 and 8 you read the plan, then run `terraform apply` with `hardened.tfvars`. Module 2 restarts its API with the hardened profile, and Module 7 uses the version written from the hardened prompt. `fix/fix.py` runs that apply for you in Modules 4, 5 and 6. In Module 1 it changes AWS directly and leaves your Terraform behind, so it is only for the incident drill, step 6 of that module's `RUNBOOK.md`.
4. Run the same scan script from step 2 again. Every check now passes.

Two guarantees hold for every project. Everything is explained, in a `LESSON.md` and in commented scripts. And everything is validated before you touch AWS: each project's scanner, and every script that judges a result, ships with an offline `--selftest`, so you are never running unproven code against your account.

Everything lives in this one repo:

```
hwz-cloud-foundation/
  module-01-cloud-foundation/     <- start here
  ...
  module-08-capstone/
  hwz-lab-console/
```

## Read these first

- `DISCLAIMER.md` before you deploy anything. Educational use, sandbox accounts only, you own the costs.
- `SECURITY.md` for the no-secrets rules and the pre-commit secret scan.
- `LICENSE.md` for what you may and may not do with this material.

## Turn on the secret scan (once per clone)

```bash
git config core.hooksPath .githooks
```

On Mac and Linux run this too. Git skips the scan if the file is not marked as runnable.

```bash
chmod +x .githooks/pre-commit
```

Then see it work. This tries to commit a made-up key, then removes the file.

Mac or Linux (Terminal):

```bash
echo AKIA"ABCDEFGHIJKLMNOP" > leak-test.txt
git add leak-test.txt
git commit -m "leak test"
git rm -q -f leak-test.txt
```

Windows (PowerShell):

```powershell
Set-Content leak-test.txt ("AKIA" + "ABCDEFGHIJKLMNOP")
git add leak-test.txt
git commit -m "leak test"
git rm -q -f leak-test.txt
```

You should see `BLOCKED: possible secret in leak-test.txt`. If you see `1 file changed`, the scan is off and the test got committed. `git reset --soft HEAD~1` takes that commit back and keeps your other work.

Already have the code? `UPDATE.md` has the steps for the newest version.

## Program modules

| Module | Chapter | Folder | Visual lab | Status |
|---|---|---|---|---|
| 1. The Cloud Foundation | 8 | `module-01-cloud-foundation` | `:5108` | Ready |
| 2. API Security on the foundation | 9 | `module-02-api-security` | `:5109` | Ready |
| 3. Observability and Detection | 10 | `module-03-observability-detection` | `:5110` | Ready |
| 4. Pillar 1: LLM Security | 11 | `module-04-llm-security` | `:5111` (shared) | Ready |
| 5. Pillar 2: AI APIs and MCP | 12 | `module-05-ai-apis-mcp` | `:5112` | Ready |
| 6. Pillar 3: Agentic AI | 13 | `module-06-agentic-ai` | `:5113` | Ready |
| 7. Pillar 4: Vibe Coding | 14 | `module-07-vibe-coding` | `:5114` | Ready |
| 7b. Project 5: Find the Security Holes in AI Written Code (Widget Store) | 14 | `module-07-vibe-coding/widget-store` | `:5117`, start with `start-lab.ps1` (Windows) or `start-lab.sh` | Ready |
| 8. Capstone: all pillars, one foundation | 15 | `module-08-capstone` | `:5115` | Ready |
| Lab Console: every module on one screen | 16 | `hwz-lab-console` | `:5116` | Ready |

Module number is chapter number minus 7. Chapter 8 is module 1.

## Two ways to run every lab

Each module ships a **CLI lab**, deploy weak, scan, harden, scan again, with an
offline `--selftest`, and a **visual lab**, a small browser console under
`visual/` that renders what that module's own scanner returns. The console runs
no checks of its own; it imports the scanner. One scanner, two renderings, so
the browser and the terminal cannot disagree with each other.

Ports are `5100 + chapter number`, 5108 to 5116, so no two visual labs collide.
The unified Lab Console (`hwz-lab-console/app.py`) runs on 5116.

```bash
cd module-01-cloud-foundation/visual
pip install -r requirements.txt
python app.py            # http://localhost:5108
```

## The shared indirect-injection lab

`module-04-llm-security/visual/` is Chapter 11's visual lab and the one lab that
is *shared*. It is the canonical indirect prompt-injection exercise, the one
from the video, and Pillars 2, 3 and 4 reference it instead of forking four
copies that drift apart. It runs offline with nothing installed:

```bash
cd module-04-llm-security/visual
pip install flask
python app.py            # http://localhost:5111
```

See `module-04-llm-security/visual/SHARED-IPI.md` for which pillar layers what on top.

## Secure, and still what your code says

Two checks, after every apply. The module's scanner says whether the stack is
secure. `tools/drift.py` says whether AWS still matches your Terraform. Run both
from the module's folder:

```bash
python3 scan/scan.py          # detect/detect.py in Module 3
python3 ../tools/drift.py     # IN SYNC, DRIFT or INCOMPLETE
```

You build with Terraform here, never in the console. Anything changed outside it is
drift. Put it back with `terraform apply`, or change the code, have it reviewed, and
apply that.

## Start now

```bash
cd module-01-cloud-foundation
# read README.md, then TEACH.md, then follow RUNBOOK.md
```

---

By Zach Marcy. Cybersecurity Architect and Mentor. 20+ years in IT, 6 in cybersecurity. I design and secure cloud environments that deploy and secure APIs and AI.

© 2026 Vigilantia Technologies INC. All rights reserved. "HackWithZach" and the HackWithZach logo are trademarks of Vigilantia Technologies INC.
