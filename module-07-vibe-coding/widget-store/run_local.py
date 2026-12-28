#!/usr/bin/env python3
###############################################################################
# run_local.py  -- start one Widget Store process, on 127.0.0.1 only.
#
#   python run_local.py weak       the vibe-coded store       127.0.0.1:5200
#   python run_local.py hardened   the hardened storefront    127.0.0.1:5201
#   python run_local.py admin      the hardened admin service 127.0.0.1:5202
#   python run_local.py console    the teaching console       127.0.0.1:5117
#
# WHY THIS FILE EXISTS
# weak/app.py is evidence. It ends with app.run(host="0.0.0.0", debug=True)
# because that is what the assistant wrote, and the scanner is supposed to find
# it (binds-all-interfaces, debug-mode-on). Running that line as written would
# put an injectable store with plaintext passwords on every network your laptop
# joins. So the lab never runs that line. This file imports the same app object
# and serves it on loopback. The code you scan is unchanged; the exposure is not.
#
# IT ANSWERS YOU, NOT OTHER WEBSITES
# Loopback alone does not keep a web page out: any site open in your browser can
# send a request to 127.0.0.1:5200, and this store hands a request to a shell.
# So requests that another site started are refused before the store sees them.
# Every attack in the lab still works, because you are the one sending it.
#
# The launchers (start-lab.ps1, start-lab.sh) call this file. You can too.
#
# (c) 2026 Vigilantia Technologies INC. TM HackWithZach.
###############################################################################
import importlib.util
import runpy
import os
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"

TARGETS = {
    "weak": (os.path.join(HERE, "weak", "app.py"), 5200),
    "hardened": (os.path.join(HERE, "hardened", "app.py"), 5201),
    "admin": (os.path.join(HERE, "hardened", "admin.py"), 5202),
    "console": (os.path.join(HERE, "visual", "app.py"), None),
}


def load(name, path):
    folder = os.path.dirname(path)
    # hardened/app.py imports its neighbours (waf, guardrails, audit).
    if folder not in sys.path:
        sys.path.insert(0, folder)
    spec = importlib.util.spec_from_file_location("widget_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def from_another_site(request, port):
    """True when a page somewhere else sent this, or reached us by another name
    (DNS rebinding). Browsers set Sec-Fetch-Site and a page cannot change it."""
    ours = {"127.0.0.1:%d" % port, "localhost:%d" % port}
    if request.host not in ours:
        return True
    site = request.headers.get("Sec-Fetch-Site")
    if site:
        return site == "cross-site"
    for name in ("Origin", "Referer"):      # older browsers
        sent = request.headers.get(name)
        if sent and sent != "null" and urlsplit(sent).hostname not in \
                ("127.0.0.1", "localhost"):
            return True
    return request.headers.get("Origin") == "null"


def main(argv):
    if len(argv) != 2 or argv[1] not in TARGETS:
        print("usage: python run_local.py weak|hardened|admin|console")
        return 2
    which = argv[1]
    path, port = TARGETS[which]
    if not os.path.exists(path):
        print("missing %s" % path)
        return 2
    os.chdir(os.path.dirname(path))
    if which != "weak":
        # hardened, admin and the console already bind 127.0.0.1 in their own
        # main blocks, so they run exactly as written.
        sys.path.insert(0, os.path.dirname(path))
        runpy.run_path(path, run_name="__main__")
        return 0
    module = load(which, path)
    from flask import request

    @module.app.before_request
    def only_you():
        if from_another_site(request, port) and request.path != "/":
            return ("Refused: another website sent this request to the lab store. "
                    "Type the address into the address bar yourself.", 403)
        if request.host.rsplit(":", 1)[0] not in (HOST, "localhost"):
            return "This lab answers on 127.0.0.1 only.", 403
        return None

    # The weak store keeps its debug pages, because "debug-mode-on" is one of
    # the findings you are meant to see. The reloader is off so the launcher
    # can stop exactly the process it started.
    print("weak store on http://%s:%d (loopback only)" % (HOST, port), flush=True)
    module.app.run(host=HOST, port=port, debug=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
