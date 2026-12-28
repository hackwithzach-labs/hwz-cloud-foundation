# Chapter 9: API Security (visual lab)

Four controls as cards, proved by firing the four attacks at your **running
API** and reading `attack.py`'s own verdicts.

```powershell
# terminal 1, in module-02-api-security: the API, weak
$env:HWZ_PROFILE="baseline"
python -m uvicorn app.main:app --port 8000

# terminal 2, in module-02-api-security/visual: the lab
pip install -r requirements.txt
python app.py                     # http://localhost:5109
```

On a Mac or Linux the switch is `export HWZ_PROFILE=baseline`.

Then flip the profile, restart the API, and refresh this page:

```powershell
$env:HWZ_PROFILE="hardened"
python -m uvicorn app.main:app --port 8000
```

Every card goes green without one line of code changing. That is the chapter.

## The rule this lab obeys

Module 2 has no scanner, because its weak/hardened switch is not in the cloud,
it is `HWZ_PROFILE` in the app process. So `apiprobe.py` gives this chapter the
same `collect_live()` / `run_checks()` pair every other module has, and it
**runs `attack.py` rather than copying it**:

```python
sys.path.insert(0, str(HERE.parent / "attack"))
import attack
shots = attack.fire(BASE_URL)      # the same four attacks, the same judges
```

Every attack and every pass/fail decision stays in the CLI's own code. If a judge
changes tomorrow, this changes with it.

Each scan is one full attack run, up to 16 of the 25 model calls the always-on
breaker allows. If a card says No verdict, restart the API and scan again.

## If the API is not running

You get one finding that tells you exactly what to start, and three amber cards,
because attacks that were never fired prove nothing.

## A4 and the honest caveat

The structured-audit control is definitively proved by a JSON line in the
server's **stderr**, which a browser cannot read. The card derives its state
from the profile the app reports on `/healthz` and says on its face that stderr
is the real proof. A lab that overstates what it verified is the exact failure
this course teaches you to catch.

Terminal equivalent: `python attack/attack.py --url http://localhost:8000`

© 2026 Vigilantia Technologies INC. ™ HackWithZach.
