# Turning a module into your own git repo

You cloned this repo, so it already has its own git history. Keep it that way:
`git pull` in this folder is how you get corrections to the labs. Do not delete
its `.git` folder.

To publish your own version of a module, copy it out, together with the ignore
file and the secret hook that sit at the top of this repo. A module copied without
them has nothing stopping a `.env`, a key file or a saved credential from going
into your first commit.

Mac, Linux or Git Bash, from the top of this repo:

```bash
mkdir ~/my-cloud-foundation
cp -R module-01-cloud-foundation/. ~/my-cloud-foundation/
cp -R .gitignore .gitattributes .githooks ~/my-cloud-foundation/
cd ~/my-cloud-foundation
git init
git config core.hooksPath .githooks
git add -A
git status            # read this list before you commit
git commit -m "Module 1: cloud foundation baseline + hwz-scan"
```

Windows PowerShell, from the top of this repo:

```powershell
New-Item -ItemType Directory $HOME\my-cloud-foundation
Copy-Item -Recurse -Force module-01-cloud-foundation\* $HOME\my-cloud-foundation
Copy-Item -Recurse -Force .gitignore, .gitattributes, .githooks $HOME\my-cloud-foundation
cd $HOME\my-cloud-foundation
git init
git config core.hooksPath .githooks
git add -A
git status            # read this list before you commit
git commit -m "Module 1: cloud foundation baseline + hwz-scan"
```

Then create an EMPTY private repo on GitHub and:

```bash
git remote add origin git@github.com:<you>/my-cloud-foundation.git
git branch -M main
git push -u origin main
```

The `.gitignore` blocks Terraform state, plan files and real tfvars, and the hook
blocks the commit if one slips through. Commit the settings, never the state.
