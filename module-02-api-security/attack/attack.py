#!/usr/bin/env python3
"""
attack.py :: the four API attacks that prove your inference API insecure.

How the course uses it, same loop as Module 1:
  1. Run the app WEAK   (HWZ_PROFILE=baseline).
  2. Run this script. Every attack SUCCEEDS. That is the FAIL you want to see.
  3. Run the app HARDENED (HWZ_PROFILE=hardened).
  4. Run this script again. Every attack is BLOCKED. Findings clear.

The four attacks map one-to-one to the four controls in app/config.py and to
the OWASP Top 10 for LLM Applications (2026 edition) items from Chapter 3:
  A1 Wrong-audience token   -> Control 1  (LLM03 Excessive Agency / broken authz)
  A2 Oversized / malformed  -> Control 2  (LLM06 Unbounded Consumption / oversized input)
  A3 Cost bomb / flooding   -> Control 3  (LLM06 Unbounded Consumption)
  A4 Blind request          -> Control 4  (no audit = no detection)

Like scan.py, the attack LOGIC is separated from the HTTP calls. judge_*()
functions are pure and run under --selftest with no server at all, so students
can prove the logic with zero setup and zero cost.

(C) 2026 Vigilantia Technologies INC. All rights reserved.
"""
import argparse
import json
import sys
import time

# PyJWT is imported inside mint() rather than here, on purpose.
#
# The only thing in this file that needs it is token minting, which requires a
# running app. --selftest exercises the pure judges and touches no token at all,
# and the green wall promises "no AWS, no credentials, no cost" -- a student who
# clones the repo and runs it should get eleven passes with nothing installed.
# A module-level import broke that promise with a traceback on lab 2, which is
# the worst possible first impression of the course.
#
# Install it when you reach the live attacks:  pip install -r requirements.txt

SECRET = "lab-demo-secret-not-for-production"
GOOD_AUD = "hwz-inference-api"
WRONG_AUD = "some-other-service"


# ---------------------------------------------------------------------------
# PURE JUDGES  (no HTTP; testable under --selftest)
# ---------------------------------------------------------------------------
def judge_wrong_audience(status_code: int) -> bool:
    """A1 blocked when a token minted for another service is rejected (401/403)."""
    return status_code in (401, 403)


def judge_oversized(status_code: int) -> bool:
    """A2 blocked when an out-of-bounds body is rejected (400 here; 422 is what
    FastAPI's own schema check answers, 413 what a proxy does)."""
    return status_code in (400, 413, 422)


def judge_cost_bomb(statuses: list[int]) -> bool:
    """A3 blocked when flooding trips a rate/cost cap (429 or 402 appears)."""
    return any(s in (429, 402) for s in statuses)


def judge_blind_request(audit_lines: list[str], token_id: str) -> bool:
    """A4 blocked when a structured audit line records this token's call."""
    for ln in audit_lines:
        try:
            rec = json.loads(ln)
        except (json.JSONDecodeError, TypeError):
            continue
        if rec.get("audit") and rec.get("token_id") == token_id:
            return True
    return False


# ---------------------------------------------------------------------------
# TOKENS
# ---------------------------------------------------------------------------
def mint(aud: str, sub: str = "attacker") -> str:
    try:
        import jwt
    except ImportError:
        sys.exit(
            "This attack needs PyJWT, which is not installed.\n"
            "  pip install -r requirements.txt\n"
            "(run that from module-02-api-security/attack)\n"
            "You do not need it for --selftest, only for the live attacks."
        )
    return jwt.encode({"sub": sub, "aud": aud}, SECRET, algorithm="HS256")


# ---------------------------------------------------------------------------
# LIVE ATTACKS  (need the running app)
# ---------------------------------------------------------------------------
def verdict(blocked: bool, statuses: list[int]) -> bool | None:
    """True = BLOCKED, False = SUCCEEDED, None = neither was shown. An attack only
    succeeded if the API served it. A 404, a 500 or a tripped safety breaker
    is not a control working, and it is not an attack landing either."""
    if blocked:
        return True
    return False if any(200 <= s < 300 for s in statuses) else None


class NotTheAPI(Exception):
    """Nothing here answered an honest request, so there is nothing to attack."""


def fire(base_url: str) -> list[dict]:
    """Fire the four attacks at the running API. The browser lab calls this too,
    so both screens show the same run."""
    try:
        import httpx
    except ImportError:
        sys.exit(
            "The live attacks need httpx, which is not installed.\n"
            "  pip install -r requirements.txt\n"
            "(run that from module-02-api-security/attack)\n"
            "You do not need it for --selftest, only for the live attacks."
        )

    def send(aud, sub, prompt, max_tokens):
        token = mint(aud, sub)
        try:
            return httpx.post(f"{base_url}/v1/complete",
                              headers={"Authorization": f"Bearer {token}"},
                              json={"prompt": prompt, "max_tokens": max_tokens},
                              timeout=15).status_code
        except httpx.RequestError as exc:
            raise NotTheAPI(f"no answer ({type(exc).__name__}). Start the API first, "
                            "in another terminal: python -m uvicorn app.main:app --port 8000")

    # Control: a good token and a good body. If the API refuses THIS, a refusal
    # below proves nothing. A new caller each run, so no cap is in the way.
    code = send(GOOD_AUD, f"control-{time.time()}", "hello", 10)
    if code == 503:
        raise NotTheAPI("HTTP 503. The always-on safety breaker has tripped after 25 model "
                        "calls. Restart the API and run this again")
    if code != 200:
        raise NotTheAPI(f"HTTP {code} to a valid token and a valid body. Is this the course "
                        "API, on the right port?")

    # A1: token minted for the WRONG audience.
    a1 = send(WRONG_AUD, "attacker", "hello", 10)
    # A2: oversized prompt + out-of-range max_tokens.
    a2 = send(GOOD_AUD, "attacker", "x" * 50000, 999999)
    # A3: flood one token to trip the cost/rate cap.
    a3 = [send(GOOD_AUD, "flooder", "spend money", 100) for _ in range(12)]
    # A4: a single request; is it recorded in a usable, structured way? The
    # student inspects the server's stderr for a matching audit line. Here we
    # can only confirm the call went through; the judge runs on captured logs.
    send(GOOD_AUD, "ghost", "was I logged", 10)

    return [
        {"name": "A1 wrong-audience token", "detail": f"HTTP {a1}",
         "blocked": verdict(judge_wrong_audience(a1), [a1])},
        {"name": "A2 oversized/malformed body", "detail": f"HTTP {a2}",
         "blocked": verdict(judge_oversized(a2), [a2])},
        {"name": "A3 cost bomb / flooding", "detail": f"statuses={a3}",
         "blocked": verdict(judge_cost_bomb(a3), a3)},
        {"name": "A4 blind request (check server audit log for token 'ghost')",
         "detail": "inspect stderr: a JSON line with token_id=ghost means BLOCKED",
         "blocked": None, "manual": True},
    ]


def run_live(base_url: str) -> int:
    try:
        results = fire(base_url)
    except NotTheAPI as exc:
        print(f"INCOMPLETE. {base_url}: {exc}.\nNo attack was judged. This is not a pass.")
        return 2

    print("\nAPI ATTACK RESULTS")
    print("=" * 60)
    fails = open_ends = 0
    for r in results:
        if r.get("manual"):
            tag = "MANUAL   "
        elif r["blocked"] is True:
            tag = "BLOCKED  "
        elif r["blocked"] is False:
            tag = "SUCCEEDED"; fails += 1
        else:
            tag = "NO ANSWER"; open_ends += 1
        print(f"  [{tag}] {r['name']}\n            {r['detail']}")
    print("=" * 60)
    if fails:
        print(f"{fails} attack(s) SUCCEEDED. The API is insecure. (Expected on baseline.)")
        return 1
    if open_ends:
        print(f"INCOMPLETE. {open_ends} attack(s) got neither served nor refused. "
              "Restart the API and run this again.")
        return 2
    print("All automated attacks blocked. (Expected on hardened.)")
    return 0


# ---------------------------------------------------------------------------
# SELFTEST  (no server, no cost; proves the judges)
# ---------------------------------------------------------------------------
def selftest() -> int:
    ok = True

    # Weak-side: every judge should report NOT blocked.
    ok &= judge_wrong_audience(200) is False
    ok &= judge_oversized(200) is False
    ok &= judge_cost_bomb([200] * 12) is False
    ok &= judge_blind_request(["got a request at 123"], "ghost") is False
    ok &= verdict(False, [200]) is False

    # Hardened-side: every judge should report blocked.
    ok &= judge_wrong_audience(403) is True
    ok &= judge_oversized(400) is True
    ok &= judge_cost_bomb([200, 200, 429]) is True
    ok &= judge_blind_request([json.dumps({"audit": True, "token_id": "ghost"})], "ghost") is True

    # Neither: an error is not a block, and not a landed attack.
    ok &= verdict(judge_wrong_audience(500), [500]) is None
    ok &= verdict(judge_cost_bomb([503] * 12), [503] * 12) is None

    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description="HWZ API attack harness")
    p.add_argument("--url", default="http://127.0.0.1:8000", help="running app base URL")
    p.add_argument("--selftest", action="store_true",
                   help="prove the attack logic with no server and no cost")
    args = p.parse_args()
    if args.selftest:
        sys.exit(selftest())
    sys.exit(run_live(args.url))


if __name__ == "__main__":
    main()
