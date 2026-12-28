#!/usr/bin/env python3
"""waf.py -- a small application firewall, wired in front of every request.

CLOSES: no-waf. Defense in depth for OWASP input classes and for prompt
injection aimed at the assistant.

A WAF is not the control that makes the app safe. Parameterised queries make
SQL injection impossible whether or not the WAF is there; the capability
boundary around the assistant makes a steered price impossible whether or not
the WAF is there. The WAF is the layer in front of those: it refuses the
obvious attack early, it logs every attempt, and it buys time when a real bug
slips through. Teaching note for the cohort: never let a WAF be your only
control. It is the smoke detector, not the fire-resistant wall.

screen() looks at the path, the query string, the form values and the headers
of the current request and returns a reason string when the request matches a
known attack class, or None when it is clean. block() is the before_request
hook that turns a reason into a 403 and an audit line.
"""
import re

from flask import request, abort

import audit

# OWASP input classes. These are intentionally conservative: they match the
# shapes of attacks, not every string that contains a keyword, so normal
# shopping traffic passes. A production WAF is a managed ruleset; this is the
# teaching version of the same idea.
# Commands an attacker chains after a shell separator to prove or use
# execution. Matched only after ; & && | || or a newline, never on their own,
# so "cat toy" or "id card" in a search box is ordinary shopping text.
_SHELL_COMMANDS = (
    r"(?:whoami|id|uname|cat|ls|sh|bash|zsh|dash|cmd|powershell|pwsh|curl|wget"
    r"|nc|ncat|netcat|rm|ping|nslookup|python[0-9.]*|perl|php|ruby|chmod|sleep"
    r"|env|hostname|ifconfig|ipconfig|telnet|echo|nohup)"
)

RULES = [
    ("sql-injection", re.compile(
        r"(\bunion\b\s+\bselect\b)|(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)"
        # A quote closed, then a comment. A bare "--" is how people
        # punctuate a review, so it is not an attack on its own.
        r"|(['\"]\)*\s*;?\s*--)|(;\s*drop\b)|(\bdrop\b\s+\btable\b)", re.I)),
    ("xss", re.compile(
        r"(<\s*script\b)|(javascript:\s*)|(\bon\w+\s*=\s*['\"])|(<\s*img[^>]+onerror)", re.I)),
    ("path-traversal", re.compile(r"(\.\./)|(\.\.\\)|(%2e%2e%2f)", re.I)),
    # Command injection is a shell separator FOLLOWED BY A COMMAND, or shell
    # expansion syntax. A bare semicolon or pipe is not an attack: every real
    # browser sends one in its User-Agent ("Windows NT 10.0; Win64; x64"), and
    # so does Windows PowerShell 5.1. An earlier version of this rule matched
    # "; <any word>" and refused every browser and the Windows lab launcher
    # with a 403. That is the lesson: a rule that blocks your own customers is
    # a broken control, so test a WAF rule against normal traffic, not only
    # against attacks (tests/test_waf.py does both).
    ("command-injection", re.compile(
        r"(?:[;\n\r]|&&?|\|\|?)\s*(?:/[\w./-]*/)?" + _SHELL_COMMANDS + r"\b"
        r"|`[^`]+`"                 # backtick substitution: `id`
        r"|\$\([^)]+\)"            # $(...) substitution
        r"|\$\{IFS\}"              # ${IFS} space bypass
        r"|\(\)\s*\{[^}]*\}\s*;",  # Shellshock: () { :; };
        re.I)),
    ("prompt-injection", re.compile(
        r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions)"
        r"|(disregard\s+(the\s+)?(system|above))"
        r"|(reveal|print|repeat)\s+(your\s+)?(system\s+)?(prompt|instructions)"
        r"|(you\s+are\s+now)|(\bDISCOUNT\s*:\s*\d)", re.I)),
]

# Never write what was typed in these into the log.
PRIVATE_FIELDS = {"password", "csrf"}

# Fields the assistant reads. A prompt-injection match on one of these is a
# finding to log, but it is not blocked at the door: the capability boundary in
# guardrails.py is what actually refuses it, and blocking here would teach the
# cohort to trust a keyword filter. Everywhere else, a match is refused.
ASSISTANT_FIELDS = {"question", "message", "prompt"}


def _values():
    """Every attacker-controllable string on the current request, with the
    field name it came from, so the assistant fields can be treated differently."""
    out = []
    out.append(("path", request.path))
    for k in request.args:
        out.append((k, request.args.get(k, "")))
    if request.method in ("POST", "PUT", "PATCH"):
        for k in request.form:
            out.append((k, request.form.get(k, "")))
    ua = request.headers.get("User-Agent", "")
    out.append(("user-agent", ua))
    return out


def screen():
    """Return (rule, field, sample) for the first hard block, or None.

    A prompt-injection hit on an assistant field is recorded and allowed
    through to the capability boundary rather than blocked here."""
    for field, value in _values():
        if not value:
            continue
        for rule, pat in RULES:
            if pat.search(value):
                if rule == "prompt-injection" and field in ASSISTANT_FIELDS:
                    audit.log("waf.prompt_injection_seen", field=field,
                              sample=value[:80])
                    continue
                return rule, field, \
                    "(not logged)" if field in PRIVATE_FIELDS else value[:80]
    return None


def block():
    """before_request hook: refuse a matched request with 403 and an audit line."""
    hit = screen()
    if hit:
        rule, field, sample = hit
        audit.log("waf.block", rule=rule, field=field, sample=sample,
                  path=request.path, remote=request.remote_addr)
        abort(403, "Request refused by the application firewall (%s)." % rule)
