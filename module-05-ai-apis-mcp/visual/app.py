#!/usr/bin/env python3
"""
Chapter 12: AI APIs and MCP Security, as a visual lab.

Five tool controls as cards, judged by the SAME scan/scan.py your terminal
runs. The headline number of this chapter is 5 -> 0.

This scanner reads your tool roles and egress from AWS, with the credentials
your terminal uses, and the rest from the posture file Terraform writes. It
follows your deploy: run `terraform apply -var-file=hardened.tfvars` and refresh.

    pip install -r requirements.txt
    python app.py           # http://localhost:5112

(c) 2026 Vigilantia Technologies INC. TM HackWithZach.
"""
import os
import sys
from pathlib import Path

from flask import jsonify, request

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR.parent / "scan"))
sys.path.insert(0, str(APP_DIR))

import scan as scanner            # noqa: E402
from hwzvisual import VisualLab   # noqa: E402

# Build the two demo postures from the scanner's own key map, so a new check
# added to scan.py automatically appears here instead of being silently
# omitted from the samples.
WEAK = {k: False for k in scanner.SNAPSHOT_KEY.values()}
HARD = {k: True for k in scanner.SNAPSHOT_KEY.values()}

CARDS = [
    {"key": "mcp-auth", "name": "MCP Authentication", "chain": "who may drive the tools",
     "why": "An unauthenticated MCP server is a remote control for your tools, left on the table. Anyone who can reach it can drive them."},
    {"key": "tool-least-priv", "name": "Per-Tool Least Privilege", "chain": "one tool, one job",
     "why": "The whole pillar in one flag. Off, every tool runs under one broad identity and a single hijacked call reaches everything. On, a hijack is contained to that tool's job."},
    {"key": "toolcall-guardrail", "name": "Tool-Call Guardrail", "chain": "arguments and results",
     "why": "A tool result is untrusted input. Without a guardrail on the way out and the way back, a poisoned result becomes the next instruction."},
    {"key": "tool-allowlist", "name": "Tool Allowlist + Schema", "chain": "only these, only this shape",
     "why": "A registered-tool allowlist with argument schemas. Anything not on the list cannot be called, and anything malformed does not reach the tool."},
    {"key": "egress-locked", "name": "Egress Lock", "chain": "where a tool may reach",
     "why": "Open internet egress from a tool is SSRF and exfiltration waiting for an excuse. Lock it and the interesting attacks stop being possible."},
]

# Each card needs its control to have been read, or it stays amber.
for c in CARDS:
    field = scanner.SNAPSHOT_KEY[c["key"]]
    c.update(requires=f"read:{field}", requires_label="run scan/scan.py to see why")
DEMO_READ = {f"read:{k}": True for k in scanner.SNAPSHOT_KEY.values()}

lab = VisualLab(
    scanner=scanner,
    chapter=12,
    pillar="Pillar 2: AI APIs & MCP",
    title="MCP Tool Abuse: 5 gaps to 0",
    subtitle="Five controls between a model and the tools it can reach.",
    cards=CARDS,
    weak_word="ABUSED",
    hard_word="CONTAINED",
    weak_line="With any of these open, one hijacked call can reach more than its own job.",
    hard_line="All five controls wired. A hijacked tool call is contained to that tool's job.",
    cli_hint="python scan/scan.py --project hwz --region us-east-1",
    chain_footer="A tool is a hand reaching out of the sandbox. <b>Five controls decide how far it can reach.</b>",
    demo_snapshots={"weak": {**WEAK, **DEMO_READ}, "hardened": {**HARD, **DEMO_READ}},
    needs_aws=True,
)

app = lab.flask_app()

# ---------------------------------------------------------------------------
# THE MOCK MCP ENDPOINT, for the three curl checks in Chapter 12.
# It follows mcp_authenticated in the posture file Terraform writes:
#   baseline  -> 200 with no token. That is the open MCP server.
#   hardened  -> 401 with a resource_metadata pointer, and the metadata behind it.
#   no stack  -> 503. Nothing deployed is not the same fact as open or locked.
# It issues no tokens, so in the hardened state every token is refused.
# ---------------------------------------------------------------------------
BASE = f"http://127.0.0.1:{lab.port}"


def mcp_locked():
    """True, False, or None when no deployed stack is described."""
    posture, _ = scanner.live.read_posture(
        os.environ.get("HWZ_MCP_POSTURE", str(APP_DIR.parent / "scan" / "posture.json")),
        str(APP_DIR.parent / "foundation"), tuple(scanner.SNAPSHOT_KEY.values()),
        lab.project, lab.region)
    return posture["mcp_authenticated"] if posture else None


@app.route("/mcp", methods=["GET", "POST"])
def mcp():
    locked = mcp_locked()
    if locked is None:
        return jsonify(error="no stack deployed. Run terraform apply in foundation/ first"), 503
    if not locked:
        return jsonify(server="hwz-mock-mcp", authenticated=False,
                       tools=["lookup_account", "send_email", "delete_account"])
    r = jsonify(error="invalid_token" if request.headers.get("Authorization") else "unauthorized")
    r.headers["WWW-Authenticate"] = (
        f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp", '
        'scope="tickets:read"')
    return r, 401


@app.route("/.well-known/oauth-protected-resource/mcp")
def resource_metadata():
    if not mcp_locked():
        return jsonify(error="this server advertises no authorization"), 404
    return jsonify(resource=f"{BASE}/mcp", authorization_servers=[BASE],
                   scopes_supported=["tickets:read"], bearer_methods_supported=["header"])


@app.route("/.well-known/oauth-authorization-server")
def server_metadata():
    if not mcp_locked():
        return jsonify(error="this server advertises no authorization"), 404
    return jsonify(issuer=BASE, authorization_endpoint=f"{BASE}/authorize",
                   token_endpoint=f"{BASE}/token", response_types_supported=["code"],
                   grant_types_supported=["authorization_code"],
                   code_challenge_methods_supported=["S256"])

if __name__ == "__main__":
    lab.flask_app = lambda: app      # keep the /mcp routes on the app that runs
    lab.run()
