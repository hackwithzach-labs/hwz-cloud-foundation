# Already have the course code? Get version 2026.12.2

This version fixes the Module 1 scanner:

- **S3 data events:** the scan now reads trails set up in the AWS console. Before, the "No S3 data events" finding never cleared on those trails.
- **Services with nothing to check:** the scan now says `NOT CHECKED` and `INCOMPLETE`. Before, it could say PASS after reading only one service.
- **A trail without the project in its name:** the scan now tells you another trail exists. Before, it said the account had no audit record.
- **The fix script:** it adds S3 data events to a trail and keeps what the trail already records.

These steps keep your work. Your Terraform settings, your state files and anything you deployed stay as they are. If you edited the scanner yourself, your edit is saved in git first.

## 1. Get the new code

Open a new window. It starts in your home folder. If you cloned the course somewhere else, change the first line to that folder.

Windows (PowerShell):

```powershell
cd $HOME\hwz-cloud-foundation
git stash push -m "my scanner edits" -- module-01-cloud-foundation/scan
git pull --no-rebase --no-edit
```

Mac (Terminal):

```bash
cd ~/hwz-cloud-foundation
git stash push -m "my scanner edits" -- module-01-cloud-foundation/scan
git pull --no-rebase --no-edit
```

`No local changes to save` is fine. It means you never edited the scanner.

## 2. Check it, no AWS needed

Windows (PowerShell):

```powershell
python module-01-cloud-foundation/scan/scan.py --selftest
```

Mac (Terminal):

```bash
python3 module-01-cloud-foundation/scan/scan.py --selftest
```

You should see:

```
selftest: trail formats and empty services -> 16 of 16 right
selftest: insecure fixture -> 13 findings (expected > 0)
selftest: secure   fixture -> 0 findings (expected 0)
selftest: PASS
```

## 3. Scan your account again

Sign in to AWS the way you did for Chapter 8. Use your own project name and region if you changed them.

Windows (PowerShell):

```powershell
.venv\Scripts\Activate.ps1
python module-01-cloud-foundation/scan/scan.py --project hwz --region us-east-1
```

Mac (Terminal):

```bash
source .venv/bin/activate
python3 module-01-cloud-foundation/scan/scan.py --project hwz --region us-east-1
```

The first line says what the scan read. The last part is one of these:

| You see | What it means | What to do |
|---|---|---|
| `FAIL` | It found real holes. | Fix them, then scan again. |
| `INCOMPLETE` | Nothing wrong in what it read, but some services had nothing to read. | Deploy the lab stack in Module 1, or check `--project` and `--region`. |
| `PASS` | Every service was read and every check passed. | Save the output for your portfolio. |

If you only built a trail so far, `INCOMPLETE` is the right answer. Deploy the weak stack next and scan again. Expect around 14 findings.

## If something stops you

**"Your local changes would be overwritten":** you edited another file that this version changes. Git lists it. Save that file the same way, then pull again. For example:

```
git stash push -m "my other edits" -- module-01-cloud-foundation/fix/fix.py
git pull --no-rebase --no-edit
```

**"CONFLICT" in scan.py:** you committed your own edit. Take the course version. Your commit stays in your history.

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

**You downloaded a ZIP and have no git:** download the repo again and replace only the `scan` and `fix` folders in `module-01-cloud-foundation`. Keep your `foundation` folder, because it holds the state of what you deployed.
