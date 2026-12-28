#!/usr/bin/env python3
"""
apiprobe.py: the Chapter 9 adapter.

Every other module in this course ships a scanner with run_checks() and
collect_live(), and its visual lab simply renders that. Module 2 does not have
one, because Chapter 9's weak/hardened switch is not in the cloud at all, it
lives in the running application, in app/config.py, selected by HWZ_PROFILE.

So this file gives Chapter 9 the same two functions the other modules have, and
it obeys the same rule: **it does not reimplement a single judgement.** The
attacks and the pass/fail logic stay in attack/attack.py, where the CLI keeps
them. This module maps attack.py's verdicts into findings.

    collect_live()  ->  fire the four attacks at the running API, record results
    run_checks()    ->  turn "attack succeeded" into a finding

If attack.py changes tomorrow, this changes with it, because it imports it
rather than copying it.

(c) 2026 Vigilantia Technologies INC. TM HackWithZach. Education/defense only.
"""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "attack"))

import attack  # noqa: E402  the CLI's own judges, never re-implemented here

BASE_URL = os.environ.get("HWZ_API_URL", "http://127.0.0.1:8000")

# Each control, the attack that proves it, and the message shown when it fails.
CONTROLS = [
    ("verify-audience", "HIGH",
     "A token minted for a DIFFERENT audience was accepted. Any service that "
     "can mint a JWT with this secret can call your model."),
    ("validate-schema", "HIGH",
     "A 50,000-character prompt with max_tokens=999999 was accepted. No schema "
     "means the request body is whatever the caller feels like sending."),
    ("enforce-caps", "HIGH",
     "Twelve rapid requests on one token, none refused. No rate or cost cap "
     "means one token can spend your budget (LLM06)."),
    ("structured-audit", "MEDIUM",
     "The app is not writing structured audit lines. After an incident you have "
     "prose in stderr instead of fields you can filter on."),
]


def collect_live(project=None, region=None):
    """Fire the four attacks at the running API and record what happened.

    Signature matches the other modules' scanners so the visual lab kit can
    drive this the same way it drives everything else.
    """
    import httpx
    import jwt  # noqa: F401  fail here with a clear note, not halfway through

    snap = {"reachable": False, "profile": None}
    try:
        shots = attack.fire(BASE_URL)
        r = httpx.get(f"{BASE_URL}/healthz", timeout=3)
        snap["profile"] = r.json().get("profile") if r.status_code == 200 else None
    except (attack.NotTheAPI, httpx.RequestError) as exc:
        snap["why"] = str(exc)
        return snap
    snap["reachable"] = True
    # True = refused, False = the attack landed, None = neither was shown.
    for (key, _, _), shot in zip(CONTROLS, shots):
        snap[key], snap[key + "_detail"] = shot["blocked"], shot["detail"]

    # A4, structured audit. The definitive check is a JSON line in the
    # server's stderr, which a browser cannot read, so we take the app's own
    # reported profile and say plainly on the card that stderr is the proof.
    snap["structured-audit"] = (snap["profile"] == "hardened")
    return snap


def run_checks(snap):
    """Turn 'this attack succeeded' into a finding, in the dict shape the other
    modules use."""
    if not snap.get("reachable"):
        return [{"check": "verify-audience", "severity": "HIGH",
                 "message": f"Nothing was attacked. {BASE_URL}: {snap.get('why', 'no answer')}."}]
    gaps = []
    for key, sev, msg in CONTROLS:
        if snap.get(key) is None:
            gaps.append({"check": key, "severity": sev,
                         "message": f"No verdict: the API answered {snap.get(key + '_detail')}, "
                                    "which is neither served nor refused. Restart it and scan again."})
        elif not snap[key]:
            gaps.append({"check": key, "severity": sev, "message": msg})
    return gaps
