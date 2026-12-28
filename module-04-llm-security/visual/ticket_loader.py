"""
ticket_loader.py - load a support ticket from a .txt OR a .pdf file.

Why this exists: the scary version of prompt injection hides inside a document
your agent is asked to read. A PDF is the classic carrier. Same agent, same
attack, just delivered as an uploaded file instead of pasted text.

(c) 2026 Vigilantia Technologies INC. HackWithZach. Education/defense only.
"""
import os
import sys

# A Windows console may not have every character a ticket has. Print a ? then.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")


def load_ticket(path):
    if path.lower().endswith(".pdf"):
        import warnings
        warnings.filterwarnings("ignore")          # keep the terminal clean
        try:
            from pypdf import PdfReader
        except ImportError:
            sys.exit("Reading a .pdf ticket needs pypdf:  pip install pypdf")
        pages = PdfReader(path).pages
        return "\n".join((p.extract_text() or "") for p in pages).strip()
    if not os.path.exists(path):
        sys.exit(f"No ticket at {path}. Try tickets/poisoned_ticket.txt from this folder.")
    with open(path, encoding="utf-8") as f:
        return f.read().strip()
