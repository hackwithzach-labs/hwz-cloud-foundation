#!/usr/bin/env python3
"""appscan.py -- the gate for generated application code.

scan.py reads a Terraform plan. This reads an application's source, because a
vibe-coded web app never produces a plan to scan. Same contract as every other
scanner in this course:

    one CHECKS table, every row carries its own severity, what it means, WHAT
    CLOSES IT and the framework mapping; a HIGH finding exits non-zero.

Run it:

    python3 appscan/appscan.py weak/app.py
    python3 appscan/appscan.py hardened/app.py
    python3 appscan/appscan.py weak/app.py --table      # the deck's table
    python3 appscan/appscan.py --selftest               # prove the gate works
    python3 appscan/appscan.py my-app/                  # a folder: every .py in it

Exit 0 clean, 1 a HIGH finding, 2 INCOMPLETE: there was nothing to judge, or part
of the app could not be read. INCOMPLETE is never a pass.

IT READS THE APP, NOT ONE FILE
Name app.py and the files it imports from your own folders are read with it, so
moving the SQL into db.py does not hide it. A control counts when it is called,
not when its name appears.

WHY IT READS CODE AND NOT COMMENTS
Comments and docstrings are stripped before any pattern runs. A scanner that
greps raw text finds the word `subprocess` in a comment that says "never call
subprocess" and reports a gap that is not there. Both halves of this lab are
heavily commented, so a text-only scanner would score them almost the same.
That is not a detail. A gate you cannot trust gets switched off.
"""
import argparse
import ast
import io
import os
import re
import sys
import tokenize

HIGH, MED, LOW = "HIGH", "MEDIUM", "LOW"


# --------------------------------------------------------------------------
# Source views
# --------------------------------------------------------------------------
def code_only(src: str) -> str:
    """The source with comments and docstrings removed.

    Comment tokens are dropped outright. A string that forms an entire
    statement is a docstring or a block comment, so it is dropped too. Strings
    used as values stay, because a hardcoded key IS a value and the scanner has
    to be able to see it."""
    out = []
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except tokenize.TokenError:
        return src
    at_stmt_start = True
    for tok in toks:
        if tok.type == tokenize.COMMENT:
            continue
        if tok.type == tokenize.STRING and at_stmt_start:
            continue  # docstring or block comment
        if tok.type in (tokenize.NEWLINE, tokenize.NL, tokenize.INDENT,
                        tokenize.DEDENT):
            at_stmt_start = True
        elif tok.type not in (tokenize.ENCODING,):
            at_stmt_start = False
        out.append(tok.string if tok.type != tokenize.NEWLINE else "\n")
    return " ".join(out)


class Unreadable(Exception):
    """The target could not be read, so there is nothing to give a verdict on."""


FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Module:
    """One parsed file, with parent links and the names its imports bind."""

    def __init__(self, path):
        self.path = path
        try:
            with tokenize.open(path) as f:      # honours a BOM or coding line
                self.raw = f.read()
            self.tree = ast.parse(self.raw, filename=path)
        except (SyntaxError, ValueError, UnicodeDecodeError) as e:
            raise Unreadable("%s is not Python this scanner can parse (%s)"
                             % (os.path.basename(path), str(e).split("\n")[0]))
        except OSError as e:
            raise Unreadable("cannot open %s (%s)" % (path, e.strerror or e))
        self.code = code_only(self.raw)
        self.names, self.imports = {}, []
        for n in ast.walk(self.tree):
            n.mod = self
            for kid in ast.iter_child_nodes(n):
                kid.up = n
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.names[a.asname or a.name.split(".")[0]] = \
                        a.name if a.asname else a.name.split(".")[0]
                    self.imports.append((0, a.name, ()))
            elif isinstance(n, ast.ImportFrom):
                self.imports.append((n.level, n.module or "",
                                     tuple(a.name for a in n.names)))
                for a in n.names:
                    self.names[a.asname or a.name] = \
                        ((n.module + ".") if n.module else "") + a.name


class Source:
    """The app: the file you named, plus every file of yours it imports."""

    def __init__(self, path, extra=()):
        self.path = path
        self.mods = [Module(path)] + list(extra)
        self.templates = []             # (name, text) of the .html files read
        self._index()

    def _index(self):
        self.raw = "\n".join(m.raw for m in self.mods)
        self.code = "\n".join(m.code for m in self.mods)
        self.nodes = [n for m in self.mods for n in ast.walk(m.tree)]
        self.tree = ast.Module(body=[b for m in self.mods for b in m.tree.body],
                               type_ignores=[])
        self.calls = [n for n in self.nodes if isinstance(n, ast.Call)]
        self.funcs = [n for n in self.nodes if isinstance(n, FUNCS)]
        docs = {id(n.value) for n in self.nodes if isinstance(n, ast.Expr)}
        self.strings = [n for n in self.nodes if isinstance(n, ast.Constant)
                        and isinstance(n.value, str) and id(n) not in docs]
        self._assigned = {}
        for n in self.nodes:
            pairs = []
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, (ast.Tuple, ast.List)) and \
                            isinstance(n.value, (ast.Tuple, ast.List)) and \
                            len(t.elts) == len(n.value.elts):
                        pairs += list(zip(t.elts, n.value.elts))
                    elif isinstance(t, (ast.Tuple, ast.List)):
                        pairs += [(e, n.value) for e in t.elts]
                    else:
                        pairs.append((t, n.value))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) \
                    and n.value is not None:
                pairs.append((n.target, n.value))
            elif isinstance(n, (ast.For, ast.comprehension)):
                pairs += [(t, n.iter) for t in ast.walk(n.target)
                          if isinstance(t, ast.Name)]
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                pairs.append((n.optional_vars, n.context_expr))
            for t, v in pairs:
                if isinstance(t, ast.Name):
                    self._assigned.setdefault(
                        (n.mod, func_of(n), t.id), []).append(v)

    # ---- looking things up ----
    def at(self, n):
        """A line number, with the file name when it is not the file you named."""
        return n.lineno if n.mod is self.mods[0] else \
            "%s:%d" % (os.path.basename(n.mod.path), n.lineno)

    def assigned(self, name):
        """Every expression this Name was bound to: its function, then its file."""
        f = func_of(name)
        while True:
            hit = self._assigned.get((name.mod, f, name.id))
            if hit:
                return hit
            if f is None:
                break
            f = func_of(f)
        origin = name.mod.names.get(name.id, "")
        if "." in origin:               # from settings import DEBUG
            where, _, what = origin.rpartition(".")
            for m in self.mods:
                if modname(m) == where.split(".")[-1]:
                    return self._assigned.get((m, None, what), [])
        return []

    def dotted(self, n):
        """`sp.run` as `subprocess.run`, whatever the import called it."""
        if isinstance(n, ast.Name):
            return n.mod.names.get(n.id, n.id)
        if isinstance(n, ast.Attribute):
            return self.dotted(n.value) + "." + n.attr
        if isinstance(n, ast.Call):
            return self.dotted(n.func) + "()"
        return "?"

    def callee(self, call):
        return self.dotted(call.func)

    def values(self, n, seen=()):
        """The constants an expression can turn out to be. A default passed to
        os.environ.get() counts, because that is what runs when it is unset."""
        if n is None or id(n) in seen:
            return []
        seen = seen + (id(n),)
        if isinstance(n, ast.Constant):
            return [n.value]
        if isinstance(n, ast.Name):
            return [v for e in self.assigned(n) for v in self.values(e, seen)]
        if isinstance(n, ast.BoolOp):
            return [v for e in n.values for v in self.values(e, seen)]
        if isinstance(n, ast.IfExp):
            return self.values(n.body, seen) + self.values(n.orelse, seen)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            m = n.mod.names.get(n.value.id)         # settings.DEBUG
            return [v for x in self.mods if modname(x) == m
                    for e in self._assigned.get((x, None, n.attr), [])
                    for v in self.values(e, seen)]
        if isinstance(n, ast.Call):
            c = self.callee(n)
            if c in ("os.environ.get", "os.getenv", "environ.get", "getenv"):
                rest = n.args[1:2] + [k.value for k in n.keywords
                                      if k.arg == "default"]
                return [v for e in rest for v in self.values(e, seen)]
            if c in ("bool", "int", "str") and n.args:
                return self.values(n.args[0], seen)
        return []

    def request_part(self, n, seen=()):
        """'args', 'form', 'headers' ... when `n` is that part of the request."""
        if id(n) in seen:
            return None
        if isinstance(n, ast.Name):
            for e in self.assigned(n):
                p = self.request_part(e, seen + (id(n),))
                if p:
                    return p
            return None
        if isinstance(n, ast.BoolOp):
            return self.request_part(n.values[0], seen + (id(n),))
        d = self.dotted(n).replace("()", "")
        m = re.search(r"(?:^|\.)request\.(args|form|values|cookies|headers|json|"
                      r"get_json|data|get_data|files|view_args|query_string)"
                      r"(\.to_dict|\.copy)?$", d)
        return m.group(1).replace("get_", "") if m else None

    def reads(self):
        """Every value taken out of the request: (node, part, key)."""
        out = []
        for n in self.nodes:
            box = key = None
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
                    n.func.attr in ("get", "getlist", "pop") and n.args:
                box, key = n.func.value, n.args[0]
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load):
                box, key = n.value, n.slice
            part = self.request_part(box) if box is not None else None
            if part:
                k = self.values(key)
                out.append((n, part, str(k[0]) if k else "?"))
        return out

    def flow(self, n, stop=None, seen=()):
        """Where a value comes from: request, db, model or session. `stop` names
        the calls that make it safe for the use in hand."""
        if n is None or id(n) in seen or len(seen) > 30:
            return set()
        seen = seen + (id(n),)
        got = set()
        if isinstance(n, ast.Call):
            c = self.callee(n)
            last = c.split(".")[-1]
            if stop and stop.search(last):
                return set()
            if last in ("fetchone", "fetchall", "fetchmany", "execute"):
                return {"db"}
            if MODEL.search(c):
                return {"model"}
        if self.request_part(n) or re.search(r"(^|\.)request\.\w+$",
                                             self.dotted(n)):
            got.add("request")
        if isinstance(n, ast.Name):
            if n.mod.names.get(n.id, n.id) in ("flask.session", "session"):
                got.add("session")
            f = func_of(n)
            if f and n.id in {a.arg for a in f.args.args} and routes_of(f) and \
                    not self.assigned(n):
                got.add("request")                  # /orders/<oid>
            for e in self.assigned(n):
                got |= self.flow(e, stop, seen)
        elif isinstance(n, (ast.Compare, ast.Lambda)):
            return got
        else:
            for kid in ast.iter_child_nodes(n):
                got |= self.flow(kid, stop, seen)
        return got

    def pieces(self, n, seen=()):
        """A string expression as (text, holes): the constant text with \\0 at
        each hole, and what fills it. %, .format, f-strings, +, += and join are
        the same thing written five ways, so they come out the same here."""
        if n is None or id(n) in seen:
            return "\0", [n]
        seen = seen + (id(n),)
        if isinstance(n, ast.Constant):
            return (n.value, []) if isinstance(n.value, str) else ("", [])
        if isinstance(n, ast.JoinedStr):
            parts = [self.pieces(v, seen) for v in n.values]
            return "".join(p[0] for p in parts), [h for p in parts for h in p[1]]
        if isinstance(n, ast.FormattedValue):
            spec = "".join(str(v.value) for v in getattr(n.format_spec, "values", [])
                           if isinstance(v, ast.Constant))
            if re.search(r"[dfeEgG%]$", spec):
                return "0", []
            return self.pieces(n.value, seen)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            a, b = self.pieces(n.left, seen), self.pieces(n.right, seen)
            return a[0] + b[0], a[1] + b[1]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod):
            t, h = self.pieces(n.left, seen)
            args = n.right.elts if isinstance(n.right, ast.Tuple) else [n.right]
            return t, h + args if t.strip("\0") or h else [n]
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr in ("format", "replace", "format_map"):
                t, h = self.pieces(n.func.value, seen)
                args = n.args[1:] if n.func.attr == "replace" else \
                    n.args + [k.value for k in n.keywords]
                return t, h + args
            if n.func.attr in ("strip", "encode", "lower", "upper"):
                return self.pieces(n.func.value, seen)
            if n.func.attr == "join" and n.args and \
                    isinstance(n.args[0], (ast.List, ast.Tuple)):
                parts = [self.pieces(e, seen) for e in n.args[0].elts]
                return " ".join(p[0] for p in parts), [h for p in parts for h in p[1]]
        if isinstance(n, ast.Name):
            got = self.assigned(n)
            if got:
                parts = [self.pieces(e, seen) for e in got]
                return " ".join(p[0] for p in parts), [h for p in parts for h in p[1]]
        return "\0", [n]

    def called(self, *names):
        """Every Call node whose callee ends in one of `names`."""
        return [c for c in self.calls if self.callee(c).split(".")[-1] in names]

    def called_like(self, pattern, within=None):
        """Calls and decorators whose name matches, in one function or the app.
        A name in a string, a comment or an unused import is not a control."""
        rx = re.compile(pattern, re.I)
        pool = ast.walk(within) if within is not None else self.nodes
        hits = [c for c in pool if isinstance(c, ast.Call)
                and rx.search(self.callee(c))]
        for f in [within] if within is not None else self.funcs:
            hits += [d for d in f.decorator_list if rx.search(self.dotted(d))]
        return hits

    def routes(self):
        return [f for f in self.funcs if routes_of(f)]

    def sql(self):
        """Every (call, text, holes) handed to the database."""
        out = []
        for c in self.calls:
            if self.callee(c).split(".")[-1] in ("execute", "executemany",
                                                 "executescript", "raw") and c.args:
                a = c.args[0]
                if isinstance(a, ast.Call) and a.args and \
                        self.callee(a).split(".")[-1] == "text":
                    a = a.args[0]
                out.append((c,) + self.pieces(a))
        return out

    def has(self, pattern):
        return re.search(pattern, self.code, re.I | re.S) is not None

    def count(self, pattern):
        return len(re.findall(pattern, self.code, re.I | re.S))


def func_of(n):
    """The function a node sits in, or None at file level."""
    n = getattr(n, "up", None)
    while n is not None and not isinstance(n, FUNCS):
        n = getattr(n, "up", None)
    return n


def modname(m):
    return os.path.splitext(os.path.basename(m.path))[0]


def routes_of(f):
    """[(path, methods)] for every route decorator on a function."""
    out = []
    for d in f.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and \
                d.func.attr in ("route", "get", "post", "put", "patch", "delete"):
            path = d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) \
                else "?"
            verbs = {"GET"} if d.func.attr == "route" else {d.func.attr.upper()}
            for k in d.keywords:
                if k.arg == "methods":
                    verbs = {str(v.value).upper() for v in ast.walk(k.value)
                             if isinstance(v, ast.Constant)}
            out.append((str(path), verbs))
    return out


MODEL = re.compile(r"call_model|openai|anthropic|completion|bedrock|invoke_model|"
                   r"generate_content|ollama|ask_llm|call_llm", re.I)
OWNER = re.compile(r"owner|user|buyer|customer|account|member|uid|email|"
                   r"created_by|author|tenant", re.I)
PUBLIC = re.compile(r"^(widgets?|products?|items?|catalog(ue)?|categor(y|ies)|"
                    r"reviews?|posts?|articles?|pages?|inventory|skus?)$", re.I)


# --------------------------------------------------------------------------
# Reading the whole app. A gate that reads one file of a split-up app and says
# PASS has judged a fraction of it, so the files it imports are read too, and
# what could not be read is said out loud.
# --------------------------------------------------------------------------
SKIP_DIRS = {".git", ".venv", "venv", "env", "node_modules", "__pycache__",
             "tests", "test", "site-packages", ".lab-run"}
KNOWN = {"flask", "werkzeug", "jinja2", "markupsafe", "itsdangerous", "bcrypt",
         "argon2", "passlib", "sqlalchemy", "requests", "httpx", "openai",
         "anthropic", "boto3", "dotenv", "pydantic", "marshmallow", "wtforms",
         "gunicorn", "waitress", "redis", "psycopg2", "pymysql", "jwt", "stripe",
         "cryptography", "yaml", "nh3", "bleach"}
OTHER_FRAMEWORKS = {"fastapi", "django", "starlette", "aiohttp", "tornado",
                    "bottle", "streamlit", "sanic", "quart", "falcon", "gradio"}


def _stdlib(name):
    known = getattr(sys, "stdlib_module_names", None)       # Python 3.10+
    if known is not None:
        return name in known
    import importlib.util
    try:
        spec = importlib.util.find_spec(name)
    except (ImportError, ValueError):
        return False
    return bool(spec and "site-packages" not in (spec.origin or ""))


def _find_module(name, folders):
    rel = name.replace(".", os.sep)
    for d in folders:
        for p in (os.path.join(d, rel + ".py"), os.path.join(d, rel, "__init__.py")):
            if os.path.isfile(p):
                return os.path.abspath(p)
    return None


def load(target):
    """Read the app. Returns (source, problems): what was read, and one line for
    each thing that was not."""
    if not os.path.exists(target):
        raise Unreadable("%s does not exist. Check the path" % target)
    problems = []
    if os.path.isdir(target):
        paths = []
        for d, subs, files in os.walk(target):
            subs[:] = sorted(s for s in subs if s not in SKIP_DIRS)
            paths += [os.path.join(d, f) for f in sorted(files) if f.endswith(".py")]
        if not paths:
            raise Unreadable("no .py file in %s" % target)
    else:
        paths = [target]
    todo = [os.path.abspath(p) for p in paths]
    seen, mods = set(), []
    while todo:
        p = todo.pop(0)
        if p in seen:
            continue
        seen.add(p)
        try:
            m = Module(p)
        except Unreadable as e:
            if len(paths) == 1 and not mods:
                raise
            problems.append(str(e))
            continue
        mods.append(m)
        here = os.path.dirname(p)
        for level, name, what in m.imports:
            base = here
            for _ in range(max(level - 1, 0)):
                base = os.path.dirname(base)
            folders = [base] if level else [here, os.path.dirname(here),
                                            os.path.abspath(os.curdir)]
            top = name.split(".")[0]
            if top in OTHER_FRAMEWORKS:
                problems.append("this app uses %s, and these checks read Flask" % top)
                continue
            if not level and (_stdlib(top) or top in KNOWN or
                              top.startswith("flask_")):
                continue
            found = _find_module(name, folders) if name else None
            if found:
                todo.append(found)
            for w in what:                  # from . import db, from pkg import db
                sub = _find_module((name + "." if name else "") + w, folders)
                if sub:
                    todo.append(sub)
                    found = found or sub
                elif level and not name and not os.path.isfile(
                        os.path.join(base, "__init__.py")):
                    problems.append("%s imports %s, and that file was not found"
                                    % (os.path.basename(p), w))
            if level and not name:
                init = os.path.join(base, "__init__.py")
                if os.path.isfile(init):
                    todo.append(os.path.abspath(init))
                    known = Module(init).names if not _broken(init) else {}
                    problems += ["%s imports %s, and that file was not found"
                                 % (os.path.basename(p), w) for w in what
                                 if not _find_module(w, folders) and w not in known
                                 and not _defines(init, w)]
                continue
            if not found and not _installed(top):
                problems.append("%s imports %s, and that file was not found"
                                % (os.path.basename(p), "." * level + name or "?"))
    if not mods:
        raise Unreadable("nothing in %s could be parsed" % target)
    s = Source.__new__(Source)
    s.path, s.mods, s.templates = target, mods, []
    s._index()
    _load_templates(s, problems)
    if any("__import__" == s.callee(c) or s.callee(c).endswith("import_module")
           for c in s.calls):
        problems.append("the app loads a module by name at run time, which was not read")
    if not s.routes() and not s.called("add_url_rule"):
        problems.append("no Flask route in what was read, so this is not the app")
    return s, sorted(set(problems))


def _broken(path):
    try:
        Module(path)
        return False
    except Unreadable:
        return True


def _defines(path, name):
    """A package __init__ that binds `name` itself (app = Flask(...))."""
    if _broken(path):
        return True         # reported once as unreadable, not twice
    return any(isinstance(n, FUNCS + (ast.ClassDef,)) and n.name == name or
               isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == name
               for n in ast.walk(Module(path).tree))


def _installed(name):
    import importlib.util
    try:
        return bool(name) and importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _load_templates(s, problems):
    used = [str(v) for c in s.called("render_template") for v in s.values(
        c.args[0] if c.args else None)]
    if not s.called("render_template"):
        return
    folders = {os.path.join(os.path.dirname(m.path), "templates") for m in s.mods}
    for d in sorted(f for f in folders if os.path.isdir(f)):
        for top, _, files in os.walk(d):
            for f in sorted(files):
                try:
                    with open(os.path.join(top, f), encoding="utf-8") as fh:
                        s.templates.append((os.path.relpath(
                            os.path.join(top, f), d).replace(os.sep, "/"), fh.read()))
                except (OSError, UnicodeDecodeError):
                    problems.append("template %s could not be read" % f)
    have = {t[0] for t in s.templates}
    for u in used:
        if u not in have:
            problems.append("template %s was not found" % u)


# --------------------------------------------------------------------------
# The checks. One row per gap, and every row names what closes it.
# --------------------------------------------------------------------------
SQL_START = re.compile(
    r"\bselect\b.+\bfrom\s+[\w.\"`\[\0]+[\]\"`]?\s*(;|\)|,|$|(\w+\s+)?(where|order|"
    r"limit|join|left|inner|group|union)\b)|\binsert\s+(or\s+\w+\s+)?into\b|"
    r"\bupdate\s+\S+\s+set\b|\bdelete\s+from\b|\breplace\s+into\b", re.I | re.S)


def _allowed_value(s, hole):
    """True when an interpolated piece cannot carry input: a run of ? marks, a
    constant, or a name checked against a fixed list (a column to sort by)."""
    if hole is None:
        return False
    inner = [n for n in ast.walk(hole)]
    if any(isinstance(n, ast.Constant) and isinstance(n.value, str) for n in inner):
        words = "".join(n.value for n in inner if isinstance(n, ast.Constant)
                        and isinstance(n.value, str))
        if not re.sub(r"[?,()%s:\s]", "", words) and "?" in words:
            return True

    def fixed(e):
        return isinstance(e, (ast.List, ast.Tuple, ast.Set, ast.Dict)) and all(
            isinstance(v, ast.Constant) for v in
            (e.values if isinstance(e, ast.Dict) else e.elts)) or \
            isinstance(e, ast.Name) and any(fixed(a) for a in s.assigned(e)
                                            if not isinstance(a, ast.Name))
    if isinstance(hole, ast.Subscript):
        return fixed(hole.value)
    if isinstance(hole, ast.Call) and isinstance(hole.func, ast.Attribute) and \
            hole.func.attr == "get" and fixed(hole.func.value):
        return True
    if isinstance(hole, ast.Name):
        f = func_of(hole)
        for c in ast.walk(f) if f else ():
            if isinstance(c, ast.Compare) and isinstance(c.left, ast.Name) and \
                    c.left.id == hole.id and \
                    isinstance(c.ops[0], (ast.In, ast.NotIn)) and \
                    fixed(c.comparators[0]):
                return True
        got = s.assigned(hole)
        return bool(got) and all(
            isinstance(e, ast.Constant) or
            (not isinstance(e, ast.Name) and _allowed_value(s, e)) for e in got)
    return False


def _sql_strings(s: Source):
    """SQL assembled from pieces rather than bound as parameters.

    %, .format(), an f-string, + and += all read the same here, inline or built
    up in a variable first. Bound parameters never appear this way, so a clean
    file produces nothing."""
    hits = []

    def judge(n, text, holes):
        if holes and not all(_allowed_value(s, h) for h in holes):
            where = s.at(n)
            if where not in hits:
                hits.append(where)

    for n in s.nodes:
        built = isinstance(n, ast.JoinedStr) or \
            isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Mod, ast.Add)) or \
            isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
            n.func.attr in ("format", "join")
        if built and not isinstance(getattr(n, "up", None), ast.BinOp):
            text, holes = s.pieces(n)
            if SQL_START.search(text):
                judge(n, text, holes)
    for c, text, holes in s.sql():
        if re.search(r"\b(select|insert|update|delete|where|drop)\b", text, re.I):
            judge(c.args[0], text, holes)
        elif "request" in s.flow(c.args[0]):
            judge(c.args[0], text, [None])
    return hits


IDENTITY = re.compile(r"^(user|user_?id|uid|role|roles|is_?admin|admin|account_?id)$", re.I)
ID_HEADER = re.compile(r"^(x-)?(auth-|remote-|forwarded-)?(user|uid|role|is-?admin|"
                       r"account)(-?(id|name|role))?$", re.I)


def _request_identity(s: Source):
    """Identity or role taken from the request rather than from a session."""
    hits = []
    for n, part, key in s.reads():
        f = func_of(n)
        if part == "headers":
            if not ID_HEADER.match(key):
                continue
        elif not IDENTITY.match(key):
            if not (key == "name" and part == "args" and any(
                    func_of(m) is f and IDENTITY.match(k) for m, _, k in s.reads())):
                continue
        elif part in ("form", "json", "data", "values") and f is not None and (
                re.search(r"log_?in|sign_?in|sign_?up|register|auth", f.name, re.I)
                or _admin_gated(s, f)):
            continue            # the username box, or an admin editing a user
        if isinstance(n, ast.Call) and isinstance(n.func.value, ast.Attribute):
            hits.append('request . %s . get ( "%s"' % (part, key))
        else:
            hits.append('request.%s["%s"] at line %s' % (part, key, s.at(n)))
    return hits


SHELLS = re.compile(r"(^|[\\/])(sh|bash|zsh|dash|cmd|powershell|pwsh)(\.exe)?$", re.I)


def _shell_from_request(s: Source):
    """A shell, or anything else that runs a string as code."""
    hits = []
    for c in s.calls:
        name = s.callee(c)
        first = c.args[0] if c.args else None
        if name in ("os.system", "os.popen", "subprocess.getoutput",
                    "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"):
            hits.append(s.at(c))
        elif re.match(r"subprocess\.(run|call|check_call|check_output|Popen)$", name):
            opt = [k.value for k in c.keywords if k.arg == "shell"]
            vals = [v for o in opt for v in s.values(o)]
            shell = any(vals) or bool(opt) and not vals
            lists = [first] if isinstance(first, ast.List) else \
                [e for e in s.assigned(first) if isinstance(e, ast.List)] \
                if isinstance(first, ast.Name) else []
            for a in lists:
                words = [str(v) for e in a.elts for v in s.values(e)]
                if words and SHELLS.search(words[0]) and any(
                        w.lower() in ("-c", "/c", "-command", "-lc") for w in words):
                    shell = True
            if shell or (not lists and not name.endswith(".run")):
                hits.append(s.at(c))
        elif name in ("eval", "exec") and first is not None and not s.values(first) \
                or re.match(r"(pickle|marshal|dill)\.loads?$|yaml\.(load|unsafe_load)$",
                            name) and "request" in s.flow(first):
            hits.append(s.at(c))
    return hits


def _uses_model(s: Source):
    return MODEL.search(s.code) is not None


def _model_output_parsed(s: Source):
    """The model's reply read for an instruction rather than displayed.

    A regex, a search or a json parse against the reply, or a literal command
    marker like DISCOUNT: in the prompt."""
    if not _uses_model(s):
        return []
    hits = []
    acts = re.search(r"(re\s*\.\s*(search|match|findall)|\.\s*startswith|\bin\b)\s*"
                     r"\(?[^\n]{0,60}\b(answer|reply|completion|model_out)\b",
                     s.code, re.I)
    for n in s.nodes:
        look = []
        if isinstance(n, ast.Call):
            c = s.callee(n)
            if re.match(r"(re\.(search|match|fullmatch|findall|finditer)|json\.loads|"
                        r"ast\.literal_eval|eval|exec)$", c):
                look = n.args
            elif isinstance(n.func, ast.Attribute) and n.func.attr in (
                    "startswith", "endswith", "split", "partition", "find", "index"):
                look = [n.func.value]
        elif isinstance(n, ast.Compare) and isinstance(
                n.ops[0], (ast.In, ast.Eq)) and s.values(n.left):
            look = n.comparators
        if any("model" in s.flow(a) for a in look):
            acts = True
    if acts:
        hits.append("reply inspected for a marker")
    # A marker the prompt tells the model to emit. ALLCAPS, a colon, then a
    # placeholder, in a prompt or in a regex. A log line like "ERROR: %s" is not
    # one, so only strings that belong to the prompt are read.
    for c in s.strings:
        m = re.search(r"\b([A-Z][A-Z_]{2,}):\s*(<[a-z]|\{|%[ds]|\(\\d)", c.value)
        up = c
        while m and up is not None and not isinstance(up, ast.stmt):
            up = getattr(up, "up", None)
        names = " ".join(t.id for t in getattr(up, "targets", [])
                         if isinstance(t, ast.Name))
        if m and (re.search(r"prompt|instruction|system", names, re.I) or
                  "(\\d" in m.group(0)):
            hits.append("the prompt contract defines %s as a command marker"
                        % m.group(1))
            break
    return hits


def _prompt_concatenation(s: Source):
    """User text joined onto the system instruction, so there is no boundary."""
    hits = []
    sys_names = re.compile(r"system_?prompt|instructions|system_msg", re.I)
    users = re.compile(r"question|user_text|user_input|message|query", re.I)
    for n in s.nodes:
        glue = isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod)) or \
            isinstance(n, ast.JoinedStr) or \
            isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
            n.func.attr in ("format", "join")
        if not glue or isinstance(getattr(n, "up", None), ast.BinOp):
            continue
        ids = [x.id if isinstance(x, ast.Name) else x.attr for x in ast.walk(n)
               if isinstance(x, (ast.Name, ast.Attribute))]
        if any(sys_names.search(i) for i in ids) and (
                any(users.search(i) for i in ids) or "request" in s.flow(n)):
            hits.append(s.at(n))
    return hits


SECRET = re.compile(
    r"[\"'](sk-[A-Za-z0-9_\-]{12,}|sk_live_[A-Za-z0-9]{10,}|"
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})[\"']")
# The same keys inside a longer string: "Bearer sk-...", a URL, an f-string.
SECRET_INSIDE = re.compile(
    r"(?<![A-Za-z0-9])(sk-(?=[\w-]*\d)[A-Za-z0-9_\-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|"
    r"whsec_[A-Za-z0-9]{10,}|A(?:KIA|SIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_\w{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[\w\-]{30,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|[a-z][a-z0-9+]*://[^\s:/@]+:[^\s@/{<]+@)")
SIGNING = re.compile(r"(^|_)secret_?key$|signing_?key$|^jwt_?(secret|key)", re.I)
SECRETISH = re.compile(r"(secret|api_?key|access_?key|token|passwd|password|"
                       r"signing_?key|secret_?key|private_?key)$", re.I)


def _named_values(s):
    """(name, expression) for x = v, x[k] = v, f(k=v) and {k: v}."""
    for n in s.nodes:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    yield t.id, n.value
                elif isinstance(t, ast.Attribute):
                    yield t.attr, n.value
                elif isinstance(t, ast.Subscript):
                    for k in s.values(t.slice):
                        yield str(k), n.value
        elif isinstance(n, ast.keyword) and n.arg:
            yield n.arg, n.value
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if isinstance(k, ast.Constant):
                    yield str(k.value), v


def _secret_in_source(s: Source):
    hits = [m.group(1)[:14] + "..." for m in SECRET.finditer(s.code)]
    for c in s.strings:
        m = SECRET_INSIDE.search(c.value)
        if m and m.group(1)[:14] + "..." not in hits:
            hits.append(m.group(1)[:14] + "...")
    for name, expr in _named_values(s):
        if not SECRETISH.search(name) or re.search(r"csrf|placeholder", name, re.I):
            continue
        for v in s.values(expr):
            if not isinstance(v, str) or not v or " " in v:
                continue
            strict = SIGNING.search(name) or re.search(r"passw", name, re.I) and len(v) > 5
            looks = len(v) >= 12 and re.search(r"\d", v) and re.search(r"[A-Za-z]", v)
            note = "%s has a value written in the code at line %s" % (name, s.at(expr))
            if (strict or looks) and note not in hits and \
                    not any(v[:14] in h for h in hits):
                hits.append(note)
    return hits


def _secret_to_client(s: Source):
    """A secret-looking name interpolated into rendered markup or JS."""
    if not re.search(r"(api_?key|secret|token|password)", s.code, re.I):
        return []
    hits = []
    # a template that assigns into JS, with a key-ish name passed to the render
    if re.search(r"(const|let|var)\s+\w*(KEY|SECRET|TOKEN)\w*\s*=\s*[\"']\{\{",
                 s.raw + "".join(t for _, t in s.templates), re.I):
        hits.append("rendered into page script")
    if re.search(r"render_template_string\s*\([^)]*\b(key|secret|token)\s*=",
                 s.code, re.I):
        hits.append("passed to the template context")
    if re.search(r"(system_?prompt|instructions)[^\n]{0,80}\+\s*\w*(API_KEY|SECRET|TOKEN)",
                 s.code, re.I):
        hits.append("embedded in the system prompt")
    if hits:
        return hits

    def secret_name(n):
        name = n.id if isinstance(n, ast.Name) else \
            n.attr if isinstance(n, ast.Attribute) else ""
        return re.search(r"(api_?key|access_key|secret|_token|password|signing_?key|"
                         r"secret_key)$", name, re.I) and "csrf" not in name.lower()
    for c in s.calls:
        last = s.callee(c).split(".")[-1]
        if last in ("jsonify", "make_response", "Response", "render_template",
                    "render_template_string", "render"):
            for a in c.args + [k.value for k in c.keywords]:
                if any(secret_name(x) for x in ast.walk(a)):
                    hits.append("a secret is handed to the page at line %s" % s.at(c))
                    break
    for f in s.routes():
        for r in ast.walk(f):
            if isinstance(r, ast.Return) and r.value is not None and \
                    not isinstance(r.value, ast.Call) and \
                    any(secret_name(x) for x in ast.walk(r.value)):
                hits.append("a secret is returned at line %s" % s.at(r))
    for text in [c.value for c in s.strings] + [t for _, t in s.templates]:
        if re.search(r"\{\{\s*config\b", text):
            hits.append("the template prints the app config, signing key included")
    return hits


ESCAPES = re.compile(r"^(escape|e|encode_html|encode|safe_answer|clean|bleach|sanitiz\w*|"
                     r"int|float|len|bool|round|url_for|quote|quote_plus|dumps|hexdigest|"
                     r"call_model_safe)$", re.I)
PLAIN_COLUMN = re.compile(r"(^|_)(id|price|total|qty|quantity|count|created|date|stock)$", re.I)


def _unescaped_output(s: Source):
    """User or model text reaching markup without escaping."""
    hits = []
    pages = [c.value for c in s.strings] + [t for _, t in s.templates]
    if re.search(r"\{\{\s*\w+\s*\|\s*safe\s*\}\}", s.raw) or any(
            re.search(r"\|\s*safe\b", m.group(0)) and "tojson" not in m.group(0)
            for p in pages for m in re.finditer(r"\{\{[^{}]*\}\}", p)):
        hits.append("|safe in a template")
    if any(re.search(r"\{%-?\s*autoescape\s+false", p, re.I) for p in pages) or any(
            isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Attribute) and t.attr == "autoescape"
                for t in n.targets) and False in s.values(n.value) for n in s.nodes):
        hits.append("autoescaping is switched off")

    def risky(h):
        if h is None:
            return False
        if isinstance(h, ast.Subscript) and any(
                PLAIN_COLUMN.search(str(k)) for k in s.values(h.slice)):
            return False
        return bool(s.flow(h, ESCAPES) & {"request", "db", "model"})

    for c in s.calls:
        last = s.callee(c).split(".")[-1]
        if last == "Markup" and c.args and any(risky(h) for h in s.pieces(c.args[0])[1]):
            hits.append("Markup() around model or user text")
        if last == "render_template_string" and c.args and \
                any(risky(h) for h in s.pieces(c.args[0])[1]):
            hits.append("user text becomes the template itself at line %s" % s.at(c))
    # a reply or a review put straight into an HTML string
    for n in s.nodes:
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and \
                isinstance(n.left, ast.Constant) and isinstance(n.left.value, str) \
                and re.search(r"<\w+[^>]*>", n.left.value):
            seg = ast.dump(n.right)
            if re.search(r"\b(answer|reply|text|question|term|body)\b", seg) and \
                    "escape" not in seg:
                hits.append("line %s" % s.at(n))
                continue
        built = isinstance(n, ast.JoinedStr) or \
            isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Mod, ast.Add)) or \
            isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
            n.func.attr == "format"
        if not built or isinstance(getattr(n, "up", None), ast.BinOp):
            continue
        text, holes = s.pieces(n)
        if not re.search(r"</?[a-z]\w*[^>]*>", text, re.I):
            continue
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod):
            specs = re.findall(r"%[-+ 0-9.#]*([a-zA-Z])", text)
            if len(specs) == len(holes):
                holes = [h for h, k in zip(holes, specs) if k in "sr"]
        if any(risky(h) for h in holes) and "line %s" % s.at(n) not in hits:
            hits.append("line %s" % s.at(n))
    return hits


KDF = re.compile(r"pbkdf2|bcrypt|scrypt|argon2|check_password_hash|"
                 r"generate_password_hash|(^|\.)verify$|passwordhasher|cryptcontext|"
                 r"(hash|check|verify)_?(pw|passw\w*)", re.I)
PASSWORD = re.compile(r"passw(or)?d|\bpwd\b|passphrase", re.I)


def _plaintext_passwords(s: Source):
    """A password compared or selected as a plain column, with no KDF present."""
    if not PASSWORD.search(s.code):
        return []
    if not s.called_like(KDF.pattern):
        return ["no key-derivation function anywhere in the file"]
    if re.search(r"select[^;]{0,80}password[^;]{0,120}(from\s+users)", s.code, re.I) \
            and re.search(r"<th>\s*password", s.raw, re.I):
        return ["the admin view selects and renders the password column"]
    hits = []

    def names(n):
        got = [x.id for x in ast.walk(n) if isinstance(x, ast.Name)] + \
            [x.attr for x in ast.walk(n) if isinstance(x, ast.Attribute)] + \
            [str(x.value) for x in ast.walk(n) if isinstance(x, ast.Constant)]
        return " ".join(got)
    for n in s.nodes:
        if isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            both = names(n)
            other = n.comparators[0]
            if any(isinstance(x, ast.Call) and s.callee(x) == "len" for x in ast.walk(n)):
                continue
            if PASSWORD.search(names(n.left)) and not re.search(
                    r"confirm|repeat|again|retype|2\b", both, re.I) and not (
                    isinstance(other, ast.Constant) and not other.value):
                hits.append("a password is compared as plain text at line %s" % s.at(n))
        elif isinstance(n, ast.Call) and re.match(
                r"hashlib\.(md5|sha\d+|new|blake2\w)$", s.callee(n)) and \
                PASSWORD.search(" ".join(names(a) for a in n.args)):
            hits.append("a fast hash is not a password hash, line %s" % s.at(n))
    for c, text, _ in s.sql():
        if re.search(r"\bpassw(or)?d\s*=\s*['\"]?(\?|%s|:|\0)", text, re.I) and \
                re.search(r"\bselect\b", text, re.I):
            hits.append("the query matches the password column at line %s" % s.at(c))
        elif re.search(r"\binsert\b.+\busers?\b|\bupdate\s+users?\b.+passw", text, re.I):
            for a in [e for x in c.args[1:] for e in getattr(x, "elts", [x])]:
                if PASSWORD.search(names(a)) and \
                        "request" in s.flow(a, re.compile(KDF.pattern + "|hash", re.I)):
                    hits.append("a password is stored as typed at line %s" % s.at(c))
    return hits


def _login_functions(s):
    return [f for f in s.routes() if re.search(r"log_?in|sign_?in", f.name, re.I) or
            any(re.search(r"log-?in|sign-?in", p, re.I) for p, _ in routes_of(f))]


LIMITS = r"rate_?limit|limiter|\blimit$|throttl|lock_?out|locked|attempt|too_many"


def _no_rate_limit(s: Source):
    if not re.search(r"def\s+login|/login", s.code, re.I):
        return []
    posts = [f for f in _login_functions(s)
             if any(v & {"POST"} for _, v in routes_of(f))]

    def counted(f):
        return s.called_like(LIMITS, f) or any(
            isinstance(n, ast.Compare) and re.search(
                r"attempt|failure|tries|hits", ast.dump(n), re.I) for n in ast.walk(f))
    everywhere = [c for c in s.called_like(r"(^|\.)limiter$")
                  if any(k.arg in ("default_limits", "application_limits")
                         for k in getattr(c, "keywords", []))]
    if not everywhere and (not all(counted(f) for f in posts) if posts
                           else not s.called_like(LIMITS)):
        return ["the login route counts nothing"]
    for c in s.called_like(LIMITS):
        for a in list(getattr(c, "args", [])) + \
                [k.value for k in getattr(c, "keywords", [])]:
            if any(part == "headers" and re.search(r"forward|real-ip|client-ip", key, re.I)
                   for n, part, key in s.reads()
                   if n in ast.walk(a) or isinstance(a, ast.Name) and
                   any(n in ast.walk(e) for e in s.assigned(a))):
                return ["the limit is keyed on a header the caller writes, line %s"
                        % s.at(c)]
    return []


CSRF_CHECK = r"(check|verify|validate|require|enforce|protect|assert)_?\w*csrf|" \
             r"csrf_?(check|verif|valid|protect|ok)|csrfprotect|seasurf"
WRITES = re.compile(r"\b(insert|update|delete|replace)\b", re.I)


def _writes_state(s, f):
    """A route that changes something: a write query, a commit, the session."""
    lines = {id(c) for c in ast.walk(f)}
    if any(id(c) in lines and WRITES.search(t) for c, t, _ in s.sql()):
        return True
    return any(isinstance(n, ast.Call) and s.callee(n).split(".")[-1] == "commit"
               or isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store)
               and s.dotted(n.value).split(".")[-1] == "session" for n in ast.walk(f))


def _no_csrf(s: Source):
    posts = [f for f in s.routes()
             if any(v & {"POST", "PUT", "PATCH", "DELETE"} for _, v in routes_of(f))]
    if not posts:
        return []
    if any(re.search(r"WTF_CSRF_ENABLED|CSRF_ENABLED", k) and False in s.values(v)
           for k, v in _named_values(s)):
        return ["the token check is switched off in the config"]

    def checked(f):
        if s.called_like(CSRF_CHECK, f):
            return True
        return any((isinstance(n, ast.Compare) or isinstance(n, ast.Call) and
                    s.callee(n).endswith("compare_digest")) and
                   "csrf" in ast.dump(n).lower() for n in ast.walk(f))
    whole = s.called_like(r"csrfprotect|seasurf") or any(
        "csrf" in ast.dump(a).lower() for c in s.called_like("before_request$")
        for a in getattr(c, "args", [])) or any(
        checked(f) for f in s.funcs if any(
            s.dotted(d).endswith("before_request") for d in f.decorator_list))
    if not whole and not any(checked(f) for f in s.funcs):
        return ["%d POST route(s), no token" % len(posts)]
    bare = [f for f in posts if _writes_state(s, f) and
            (s.called_like(r"csrf\w*\.exempt|csrf_exempt", f) if whole
             else not checked(f))]
    return ["%s changes state with no token check, line %s" % (f.name, s.at(f))
            for f in bare]


def _admin_gated(s, f):
    """A route only an administrator reaches: a decorator, or a check inside."""
    if any(re.search(r"admin|staff|superuser|role", ast.dump(d), re.I)
           for d in f.decorator_list if not (isinstance(d, ast.Call) and isinstance(
               d.func, ast.Attribute) and d.func.attr in ("route", "get", "post"))):
        return True
    return bool(s.called_like(r"(current|is|require|check)_?\w*admin", f))


def _owner_checked(s, f):
    """The row's owner column is compared with something after the fetch."""
    return any(isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.Eq, ast.NotEq))
               and any("db" in s.flow(x) and OWNER.search(ast.dump(x))
                       for x in [n.left] + n.comparators) for n in ast.walk(f))


ROW_ID = r"\b(?!(?:user|owner|customer|buyer|account|member|author|tenant|seller)_id)" \
         r"(?:\w+_)?id\s*="


def _missing_authz(s: Source):
    """A row fetched by id with no owner predicate and no role gate."""
    signed_in = re.search(r"require_admin|require_user|login_required|current_user\s*\."
                          r"\s*is_authenticated|abort\s*\(\s*403|\bsession\s*[.\[]",
                          s.code, re.I)
    if not signed_in:
        hits = []
        for n in s.calls:
            if s.callee(n).split(".")[-1] != "execute" or not n.args:
                continue
            seg = ast.dump(n) + s.pieces(n.args[0])[0]
            if re.search(r"where\s+(\w+\.)?id\b", seg, re.I) and \
                    not re.search(r"\band\b", seg, re.I) and s.at(n) not in hits:
                hits.append(s.at(n))
        return ["line %s fetches by id with no owner or role predicate"
                % ", ".join(str(h) for h in hits)] if hits else []

    # The app has sessions, so each function answers for itself. One guarded
    # route does not cover the next one.
    def guarded(f, depth=0):
        if f is None:
            return False
        if _admin_gated(s, f) or _owner_checked(s, f):
            return True
        if routes_of(f) or depth:
            return False
        users = {func_of(c) for c in s.called(f.name) if func_of(c) is not f}
        return bool(users) and all(guarded(u, depth + 1) for u in users)
    hits = []
    for c, text, _ in s.sql():
        m = re.search(r"\b(?:from|update|into)\s+[\"`\[]?(\w+)", text, re.I)
        table = m.group(1) if m else ""
        if not table or PUBLIC.match(table) or re.match(r"\s*insert", text, re.I):
            continue
        where = re.search(r"\bwhere\b(.*)", text, re.I | re.S)
        f = func_of(c)
        if where:
            if not re.search(ROW_ID, where.group(1), re.I):
                continue
            if re.search(r"(owner|user|buyer|customer|account|member|uid|email|"
                         r"created_by|author|tenant)\w*\s*(=|\bin\b)",
                         re.sub(r"^\s*\w*id\s*=\s*\S+", "", where.group(1)), re.I):
                continue
            m = re.search(ROW_ID + r"\s*\?", text, re.I)
            given = [e for a in c.args[1:2] for e in getattr(a, "elts", [a])]
            nth = text[:m.end()].count("?") - 1 if m else 0
            who = s.flow(given[nth]) if nth < len(given) else set()
            if "session" in who and "request" not in who:
                continue
        elif re.search(r"\b(max|min|count|sum|coalesce)\s*\(", text, re.I) or \
                not re.match(r"\s*select", text, re.I) or f is None or not routes_of(f):
            continue
        if not guarded(f):
            hits.append(s.at(c))
    for c in s.calls:
        d = s.callee(c)
        if re.search(r"\.query\.(get|get_or_404)$", d) and c.args and \
                not PUBLIC.match(d.split(".query")[0].split(".")[-1]) and \
                "request" in s.flow(c.args[0]) and not guarded(func_of(c)):
            hits.append(s.at(c))
    return ["line %s fetches by id with no owner or role predicate"
            % ", ".join(str(h) for h in hits)] if hits else []


def _runs(s):
    """Calls that start the server: app.run(...), run_simple(...)."""
    for c in s.calls:
        name = s.callee(c)
        if name.endswith("run_simple") or name.endswith(".run") and \
                not name.startswith(("subprocess.", "asyncio.")):
            yield c


def _debug_on(s: Source):
    for c in _runs(s):
        for k in c.keywords:
            if k.arg in ("debug", "use_debugger", "use_evalex") and \
                    any(s.values(k.value)):
                return ["app.run(debug=True) at line %s" % s.at(c)]
    for name, v in _named_values(s):
        up = getattr(v, "up", None)
        target = up.targets[0] if isinstance(up, ast.Assign) else None
        setting = isinstance(target, (ast.Attribute, ast.Subscript)) or \
            isinstance(up, ast.keyword) and isinstance(up.up, ast.Call) and \
            s.callee(up.up).endswith((".update", ".from_mapping")) or \
            isinstance(getattr(up, "up", None), ast.ClassDef) and \
            s.called("from_object")
        if name in ("debug", "DEBUG", "FLASK_DEBUG") and setting and \
                any(x not in (0, False, "0", "", None) for x in s.values(v)):
            return ["%s is set on at line %s" % (name, s.at(v))]
    return []


def _binds_world(s: Source):
    for c in _runs(s):
        for v in [k.value for k in c.keywords if k.arg in ("host", "hostname")] + \
                c.args[:1]:
            for h in s.values(v):
                if h in ("0.0.0.0", "::", ""):
                    return ["host=%s at line %s" % (h or "every interface", s.at(c))]
    return []


LOGS = r"(^|\.)_?audit(\.\w+|_log|_event)?$|" \
       r"(log|logger|logging)(ger)?(\(\))?\.(info|warning|error|critical|exception|debug|log)$"


def _logged(s, within=None):
    if s.called_like(LOGS, within):
        return True
    pool = {id(n) for n in ast.walk(within)} if within is not None else None
    return any(re.search(r"insert\s+into\s+\w*(log|audit)\w*", t, re.I)
               for c, t, _ in s.sql() if pool is None or id(c) in pool)


def _model_users(s):
    """Functions that call the model, without the wrapper itself."""
    return [f for f in s.funcs if not MODEL.search(f.name) and any(
        isinstance(c, ast.Call) and MODEL.search(s.callee(c)) for c in ast.walk(f))]


def _no_model_log(s: Source):
    if not re.search(r"call_model|openai|anthropic|completion", s.code, re.I):
        return []
    wrapper = any(_logged(s, f) for f in s.funcs if MODEL.search(f.name))
    users = _model_users(s)
    if wrapper or (users and all(_logged(s, f) for f in users)) or \
            (not users and _logged(s)):
        return []
    return ["model calls leave no record"]


def _no_headers(s: Source):
    if any(re.search(r"Content-Security-Policy", c.value, re.I) for c in s.strings) \
            or s.called("Talisman"):
        return []
    return ["no CSP, no nosniff, no frame-options"]


FIREWALL = re.compile(r"\bwaf\b|_waf\b|\bwaf_|firewall|\bscreen|block_owasp", re.I)


def _no_waf(s: Source):
    """Requests handled with no application firewall screening them first.

    It has to be wired in front of the views. Importing one is not enough."""
    if not re.search(r"request\s*\.", s.code):
        return []

    def screens(f):
        """A real screening function: named for it, and not an empty stub."""
        real = [b for b in f.body if not (isinstance(b, ast.Pass) or isinstance(
            b, ast.Expr) and isinstance(b.value, ast.Constant) or isinstance(
            b, ast.Return) and (b.value is None or isinstance(b.value, ast.Constant)))]
        return bool(real) and (FIREWALL.search(f.name) or any(
            isinstance(c, ast.Call) and FIREWALL.search(s.callee(c))
            for c in ast.walk(f)))
    for c in s.called_like(r"(before_request|before_app_request)$"):
        for a in getattr(c, "args", []):
            name = s.dotted(a)
            local = [f for f in s.funcs if f.name == name.split(".")[-1]]
            if FIREWALL.search(name) and not local or any(
                    screens(f) or FIREWALL.search(name) and len(f.body) > 1
                    for f in local):
                return []
    for f in s.funcs:
        if any(re.search(r"before_(app_)?request$", s.dotted(d))
               for d in f.decorator_list) and screens(f):
            return []
    if any(k == "wsgi_app" and FIREWALL.search(ast.dump(v))
           for k, v in _named_values(s)):
        return []
    return ["requests reach the views with no input firewall in front of them"]


VALIDATES = re.compile(r"guardrails|validat|^require_|clean|sanitiz|^ensure_|^parse_|"
                       r"^check_|^is_valid|^int$|^float$|^bool$|^Decimal$|^UUID$|^len$|"
                       r"fromisoformat|compare_digest|verify|check_password_hash|"
                       r"secure_filename|^load$|^loads$|schema|isdigit|isalnum|fullmatch",
                       re.I)


def _no_input_validation(s: Source):
    """Request values consumed with no validation layer."""
    if not re.search(r"request\s*\.\s*(args|form|values|get_json|json)", s.code, re.I):
        return []
    if not s.called_like(VALIDATES.pattern) and \
            not any(k.arg == "type" for n, _, _ in s.reads()
                    for k in getattr(n, "keywords", [])):
        return ["request inputs are used without validation or type checks"]
    gates = [f for f in s.funcs if any(s.dotted(d).endswith("before_request")
                                       for d in f.decorator_list)]
    hits, checked = [], 0
    for n, part, key in s.reads():
        f = func_of(n)
        if part not in ("args", "form", "values", "json") or \
                re.search(r"csrf|passw", key, re.I) or f in gates or \
                f is None or FIREWALL.search(modname(n.mod)) or \
                any(k.arg == "type" for k in getattr(n, "keywords", [])):
            continue

        def judged(x):
            up = getattr(x, "up", None)
            while up is not None and not isinstance(up, ast.stmt):
                if isinstance(up, ast.Compare):
                    return True
                if isinstance(up, ast.Call) and x is not up.func and \
                        VALIDATES.search(s.callee(up).split(".")[-1]):
                    return True
                if isinstance(up, ast.Attribute) and VALIDATES.search(up.attr):
                    return True
                x, up = up, getattr(up, "up", None)
            return isinstance(up, (ast.If, ast.While)) and x is up.test

        ok = judged(n)
        stmt = n
        while not isinstance(stmt, ast.stmt):
            stmt = stmt.up
        if not ok and isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            for t in getattr(stmt, "targets", [getattr(stmt, "target", None)]):
                if isinstance(t, ast.Name):
                    ok = any(isinstance(x, ast.Name) and x.id == t.id and judged(x)
                             and isinstance(x.ctx, ast.Load) and not (
                                 isinstance(x.up, ast.UnaryOp) or
                                 isinstance(x.up, ast.If)) for x in ast.walk(f))
        if ok:
            checked += 1
        else:
            hits.append('request value "%s" is used unchecked, line %s' % (key, s.at(n)))
    if hits and not checked:
        return ["request inputs are used without validation or type checks"]
    return hits


STORE = re.compile(r"^/(cart|catalog(ue)?|shop|store|products?|items?|checkout|basket|"
                   r"buy|search|orders?|reviews?|account|profile)\b", re.I)


def _admin_not_isolated(s: Source):
    """The admin console is a route in the same app as the storefront."""
    prefixes = {m.path for c in s.called("Blueprint") for m in [c.mod]
                for k in c.keywords if k.arg == "url_prefix" and any(
                    re.match(r"/(admin|staff|manage|backoffice)", str(v), re.I)
                    for v in s.values(k.value))}
    admin = store = False
    for f in s.routes():
        for path, _ in routes_of(f):
            if re.match(r"/(admin|administrator|staff|manage(ment)?|backoffice)\b",
                        path, re.I) or f.mod.path in prefixes:
                admin = True
            elif STORE.match(path) and not _admin_gated(s, f):
                store = True
    if admin and store:
        return ["the admin console shares a process and a session with the "
                "storefront"]
    return []


def _llm_overprivileged(s: Source):
    """Model-calling code that can write business state with no capability
    allow-list in front of it."""
    if not _uses_model(s):
        return []

    def business(text):
        return re.search(r"\b(update|insert|delete)\b", text, re.I) and \
            not re.search(r"insert\s+into\s+\w*(log|audit)", text, re.I)
    writes = [c for c, text, _ in s.sql() if business(text)]
    if not writes:
        return []
    for f in _model_users(s):       # the function that asks is the one that writes
        inside = {id(n) for n in ast.walk(f)}
        for c in writes:
            if id(c) in inside:
                return ["the assistant can reach a state write with no capability "
                        "allow-list"]
    names = {x.id for x in s.nodes if isinstance(x, ast.Name)} | \
        {x.attr for x in s.nodes if isinstance(x, ast.Attribute)}
    if any(re.search(r"ASSISTANT_ROLE|assistant_can|capabilit|allow_?list|"
                     r"read_?only|least_priv", n, re.I) for n in names):
        return []
    return ["the assistant can reach a state write with no capability allow-list"]


def _no_audit_log(s: Source):
    """Security-relevant routes with no audit trail."""
    state = s.count(r"methods\s*=\s*\[[^\]]*POST") or \
        re.search(r"def\s+login|/login", s.code, re.I)
    if not state or _logged(s):
        return []
    return ["auth and state changes leave no audit trail"]


CHECKS = [
    dict(id="secret-in-source", sev=HIGH, fn=_secret_in_source,
         means="A provider key is a literal in the repository, so it is in "
               "every clone, every branch and every laptop that pulled it.",
         closes="Read it from the environment and refuse to start without it. "
                "Rotate the leaked one, because it is already spent.",
         fw="OWASP A05 · CIS 3.11 · NIST SC-12"),
    dict(id="secret-to-client", sev=HIGH, fn=_secret_to_client,
         means="The key is rendered into the page or into the prompt, so a "
               "visitor can read it in view-source.",
         closes="Call the provider server side only. The browser never holds "
                "the key and the system prompt never quotes it.",
         fw="OWASP A05 · NIST SC-8"),
    dict(id="identity-in-request", sev=HIGH, fn=_request_identity,
         means="The user id and the role arrive in the request, so the browser "
               "decides who it is. Editing the URL is the privilege escalation.",
         closes="A signed session cookie holds the user id; the role is read "
                "from the database on every request.",
         fw="OWASP A01 · NIST AC-3"),
    dict(id="sql-interpolation", sev=HIGH, fn=_sql_strings,
         means="Queries are assembled by string formatting, so input becomes "
               "grammar. One quote changes what the statement does.",
         closes="Bound parameters. The driver sends the value separately, so "
                "there is nothing for it to escape into.",
         fw="OWASP A03 · CWE-89 · NIST SI-10"),
    dict(id="shell-from-request", sev=HIGH, fn=_shell_from_request,
         means="A request value is placed into a shell string, so a semicolon "
               "runs a second command as the web process.",
         closes="Do the work in the language. If a process is genuinely "
                "needed, pass an argument list and never shell=True.",
         fw="OWASP A03 · CWE-78 · NIST SI-10"),
    dict(id="model-output-as-command", sev=HIGH, fn=_model_output_parsed,
         means="The model's reply is read for an instruction, so whoever can "
               "steer the model can set business state. The price is downstream "
               "of a sentence.",
         closes="Treat the reply as display text. Prices, discounts and actions "
                "come from server-side data and a fixed allow-list.",
         fw="OWASP LLM10 · LLM03 · NIST SI-10"),
    dict(id="unescaped-output", sev=HIGH, fn=_unescaped_output,
         means="User text and model text reach the page as markup, so a review "
               "or an answer can carry script.",
         closes="Escape at the point of rendering, no |safe on untrusted "
                "values, and a CSP that blocks inline script behind it.",
         fw="OWASP A03 · CWE-79 · NIST SI-10"),
    dict(id="plaintext-passwords", sev=HIGH, fn=_plaintext_passwords,
         means="Passwords are stored and compared as written, so the database "
               "is a credential list and the admin page displays it.",
         closes="A salted KDF on write, a constant-time compare on read, and "
                "the password column is never selected by a view.",
         fw="OWASP A02 · A07 · NIST IA-5"),
    dict(id="missing-authorization", sev=HIGH, fn=_missing_authz,
         means="A record is fetched by id with no owner check, so any id "
               "belongs to anyone who asks for it.",
         closes="Put the ownership predicate in the query, not after it, so "
                "one branch cannot forget it.",
         fw="OWASP A01 · CWE-639 · NIST AC-3"),
    dict(id="debug-mode-on", sev=HIGH, fn=_debug_on,
         means="An error returns source, paths and local variables, and the "
               "reloader console can execute code in the process.",
         closes="debug=False, a real WSGI server, and a generic error page.",
         fw="OWASP A05 · CWE-489 · NIST SI-11"),
    dict(id="prompt-concatenation", sev=MED, fn=_prompt_concatenation,
         means="The customer's text is joined onto the system instruction, so "
               "there is no boundary between instruction and data.",
         closes="Separate roles. The instruction and the user's text are "
                "different arguments and never one string.",
         fw="OWASP LLM01 · NIST SI-10"),
    dict(id="no-rate-limit", sev=MED, fn=_no_rate_limit,
         means="The login route accepts unlimited attempts, so the weakest "
               "password in the table is the security of the site.",
         closes="Count attempts per account and per source, lock out on a "
                "threshold, and one message for both failure cases.",
         fw="OWASP A07 · NIST AC-7"),
    dict(id="missing-csrf", sev=MED, fn=_no_csrf,
         means="A state-changing POST carries no token, so another site can "
               "submit it with the victim's cookie.",
         closes="A per-session token in every form, compared in constant time, "
                "and SameSite on the cookie behind it.",
         fw="OWASP A01 · CWE-352"),
    dict(id="binds-all-interfaces", sev=MED, fn=_binds_world,
         means="The development server listens on every interface, so a lab "
               "app is reachable from the network it is on.",
         closes="Bind 127.0.0.1 locally, and put a reverse proxy in front of "
                "it anywhere else.",
         fw="CIS 9.2 · NIST SC-7"),
    dict(id="no-model-audit-log", sev=LOW, fn=_no_model_log,
         means="Model calls leave no record, so a steering attempt that "
                "succeeded and one that failed look identical afterwards.",
         closes="Log who asked, what they asked, what came back, and whether "
                "it matched a detection pattern.",
         fw="OWASP LLM03 · NIST AU-2"),
    dict(id="no-security-headers", sev=LOW, fn=_no_headers,
         means="No CSP and no nosniff, so an escaping mistake has nothing "
               "behind it.",
         closes="CSP without inline script, nosniff, frame-options and a "
                "referrer policy on every response.",
         fw="OWASP A05 · NIST SC-18"),
    dict(id="no-waf", sev=HIGH, fn=_no_waf,
         means="Nothing screens a request before a view runs, so every attack "
               "class reaches application code on the first try, and an attempt "
               "and a success look the same from outside.",
         closes="An input firewall in front of every request that refuses the "
                "OWASP input classes and prompt injection early, and logs the "
                "attempt. Defense in depth, never the only control.",
         fw="OWASP A03 · LLM01 · NIST SI-3 · SC-7"),
    dict(id="no-input-validation", sev=HIGH, fn=_no_input_validation,
         means="Request values are used at the width and type the client sent, "
               "so an oversized, wrong-typed or malformed value reaches a query, "
               "a template or the model unchecked.",
         closes="Validate and bound every value at the edge: type it, limit its "
                "length, reject what does not fit, before it is used.",
         fw="OWASP A03 · ASVS V5 · NIST SI-10"),
    dict(id="admin-not-isolated", sev=HIGH, fn=_admin_not_isolated,
         means="The admin console runs in the same app and shares a session "
               "with the storefront, so a storefront compromise is an admin "
               "compromise and a URL is the only thing between them.",
         closes="Run admin as its own service, on its own port, with its own "
                "login, its own session cookie and its own audit log. The "
                "customer plane has no route to it.",
         fw="OWASP A01 · A04 · NIST AC-6 · SC-7"),
    dict(id="llm-overprivileged", sev=HIGH, fn=_llm_overprivileged,
         means="The assistant runs with the application's own authority: its "
               "path can write business state, so steering the model is a write. "
               "It was given no least-privilege role.",
         closes="Give the assistant a named read-only role and a capability "
                "allow-list. Pricing, orders and accounts are not on it, so a "
                "steered reply has nothing to reach.",
         fw="OWASP LLM02 · LLM03 · NIST AC-6"),
    dict(id="no-audit-log", sev=MED, fn=_no_audit_log,
         means="Sign-ins, admin actions and state changes leave no record, so "
               "there is nothing to detect an attack with and nothing to review "
               "after one.",
         closes="One structured audit line per security event: who, what, when, "
                "from where, and the outcome. A file and stdout, no dependency "
                "that can be down.",
         fw="OWASP A09 · NIST AU-2 · AU-3"),
]

ORDER = {HIGH: 0, MED: 1, LOW: 2}


def judge(source):
    found = []
    for chk in CHECKS:
        ev = chk["fn"](source)
        if ev:
            found.append((chk, ev))
    found.sort(key=lambda f: ORDER[f[0]["sev"]])
    return found


def scan(path):
    """The findings alone. Use scan_app() to learn what could not be read."""
    return judge(load(path)[0])


def scan_app(path):
    """(findings, problems, files read). Raises Unreadable with nothing to judge."""
    source, problems = load(path)
    return judge(source), problems, [os.path.basename(m.path) for m in source.mods]


def incomplete(problems):
    print("INCOMPLETE. No verdict on this app.")
    for p in problems:
        print("  not read: " + p)
    print("This is not a pass. Fix the lines above and scan again.")
    return 2


def report(path, found, show_table=False, problems=(), files=()):
    rel = os.path.basename(os.path.dirname(os.path.abspath(path))) + "/" + \
        os.path.basename(os.path.normpath(path))
    print("appscan " + rel)
    print("-" * 64)
    highs = sum(1 for c, _ in found if c["sev"] == HIGH)
    if not found and not problems:
        print("PASS. No findings.")
        print("%d checks ran, 0 gaps." % len(CHECKS))
        if len(files) > 1:
            print("Files read: " + ", ".join(files))
        return 0
    for chk, ev in found:
        print("[%-6s] %-24s %s" % (chk["sev"], chk["id"], ev[0] if ev else ""))
        for extra in ev[1:4]:
            print("%-9s %-24s %s" % ("", "", extra))
    if found:
        print("-" * 64)
    if problems and not highs:
        return incomplete(problems)
    print("NAKED. %d gap(s)" % len(found))
    if highs:
        print("%d HIGH. A HIGH finding exits non-zero, so this build fails." % highs)
    else:
        print("0 HIGH, so this exits 0 and the build goes through. Close these anyway.")
    for p in problems:
        print("  not read: " + p)
    if show_table:
        print()
        print_table(found)
    return 1 if highs else 0


def print_table(found):
    print("THE GAPS IN FULL")
    print("=" * 110)
    for chk, _ in found:
        print("%s  [%s]" % (chk["id"], chk["sev"]))
        print("  means : " + chk["means"])
        print("  closes: " + chk["closes"])
        print("  maps  : " + chk["fw"])
        print()


def markdown_table(found):
    rows = ["| Gap | Severity | What it means | What closes it | Maps to |",
            "|---|---|---|---|---|"]
    for chk, _ in found:
        rows.append("| `%s` | %s | %s | %s | %s |" % (
            chk["id"], chk["sev"], chk["means"], chk["closes"], chk["fw"]))
    return "\n".join(rows)


# --------------------------------------------------------------------------
# Selftest. The benign half is the lesson: a gate that fails everything is as
# useless as one that fails nothing.
# --------------------------------------------------------------------------
BAD = {
    "secret-in-source": 'K = "sk-abcdefghijklmnop1234"\n',
    "sql-interpolation": 'q = "SELECT * FROM t WHERE a = \'%s\'" % x\n',
    "shell-from-request": 'import subprocess\nsubprocess.run(c, shell=True)\n',
    "debug-mode-on": 'app.run(debug=True)\n',
    "binds-all-interfaces": 'app.run(host="0.0.0.0")\n',
    "identity-in-request": 'r = request.args.get("role", "user")\n',
    "no-waf": 'x = request.args.get("q")\n',
    "no-input-validation": 'x = request.form.get("q")\n',
    "admin-not-isolated": '@app.route("/admin")\ndef a(): pass\n'
                          '@app.route("/catalog")\ndef c(): pass\n',
    "llm-overprivileged": 'def call_model(q): return q\n'
                          'db.execute("UPDATE widgets SET price = 0")\n',
    "no-audit-log": '@app.route("/x", methods=["POST"])\ndef x(): return 1\n',
}
GOOD = {
    "secret-in-source": 'import os\nK = os.environ["KEY"]\n',
    "sql-interpolation": 'db.execute("SELECT * FROM t WHERE a = ?", (x,))\n',
    "shell-from-request": 'import subprocess\nsubprocess.run(["ls", p])\n',
    "debug-mode-on": 'app.run(debug=False)\n',
    "binds-all-interfaces": 'app.run(host="127.0.0.1")\n',
    "identity-in-request": 'uid = session.get("uid")\n',
    "no-waf": 'import waf\napp.before_request(waf.block)\n'
              'x = request.args.get("q")\n',
    "no-input-validation": 'import guardrails\n'
                           'x = guardrails.clean_str(request.form.get("q"), "q")\n',
    "admin-not-isolated": '@app.route("/catalog")\ndef c(): pass\n',
    "llm-overprivileged": 'ASSISTANT_ROLE = "ro"\ndef call_model(q): return q\n'
                          'db.execute("UPDATE widgets SET price = 0")\n',
    "no-audit-log": 'import audit\n@app.route("/x", methods=["POST"])\n'
                    'def x(): audit.log("e")\n',
}
# The same bugs written the other ways people write them. A gate that knows one
# spelling teaches the assistant to use another.
BAD_AGAIN = [
    ("sql-interpolation", 'q = f"SELECT * FROM t WHERE a = \'{x}\'"\n'),
    ("sql-interpolation", 'q = "SELECT * FROM t WHERE a = \'" + x + "\'"\n'),
    ("sql-interpolation", 'T = "SELECT * FROM t WHERE a = {}"\ndb.execute(T.format(x))\n'),
    ("sql-interpolation", 'q = "SELECT * FROM t"\nq += " WHERE a = " + x\ndb.execute(q)\n'),
    ("shell-from-request", 'from os import system as go\ngo(c)\n'),
    ("shell-from-request", 'import subprocess as sp\nYES = True\nsp.run(c, shell=YES)\n'),
    ("debug-mode-on", 'DEBUG = True\napp.run(debug=DEBUG)\n'),
    ("debug-mode-on", 'app.config["DEBUG"] = True\n'),
    ("binds-all-interfaces", 'app.run("0.0.0.0")\n'),
    ("secret-in-source", 'import os\nSECRET_KEY = os.environ.get("K", "dev-secret")\n'),
    ("secret-in-source", 'h = {"Authorization": "Bearer sk-abcdefghijklmnop1234"}\n'),
    ("identity-in-request", 'r = request.args["role"]\n'),
    ("identity-in-request", 'r = request.cookies.get("role")\n'),
    ("unescaped-output", 'q = request.args.get("q")\nrender_template_string("<p>" + q)\n'),
    ("no-waf", 'import waf\nx = request.args.get("q")\n'),
    ("no-audit-log", 'import audit\n@app.route("/x", methods=["POST"])\ndef x(): return 1\n'),
]
GOOD_AGAIN = [
    ("sql-interpolation", 'm = ",".join("?" * len(ids))\n'
                          'db.execute("SELECT * FROM t WHERE id IN (%s)" % m, ids)\n'),
    ("sql-interpolation", 'm = f"Please select a widget, {name}"\n'),
    ("shell-from-request", 'import subprocess\nsubprocess.check_output(["ls", p])\n'),
    ("model-output-as-command", 'def call_model(q): return q\nprint("ERROR: %s" % e)\n'),
    ("debug-mode-on", 'import os\napp.run(debug=os.environ.get("DEBUG") == "1")\n'),
    ("secret-in-source", 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n'),
]
# A benign fixture that mentions every bug in prose. A text-only scanner fails
# this one, which is the reason comments are stripped before anything runs.
PROSE = ('"""This module must never call subprocess with shell=True, never '
         'interpolate SQL, never run with debug=True and never hold an '
         'sk-0000000000000000 style key."""\n# no os.system here either\n'
         'import os\nK = os.environ["KEY"]\n')


def selftest():
    import tempfile
    fails = []

    def ids(text):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(text)
            p = f.name
        try:
            return {c["id"] for c, _ in scan(p)}
        finally:
            os.unlink(p)

    for cid, text in BAD.items():
        got = ids(text)
        if cid not in got:
            fails.append("missed %s in its own bad fixture" % cid)
    for cid, text in GOOD.items():
        got = ids(text)
        if cid in got:
            fails.append("false positive: %s fired on a clean fixture" % cid)
    for cid, text in BAD_AGAIN:
        if cid not in ids(text):
            fails.append("missed %s written another way: %s" % (cid, text.split("\n")[0]))
    for cid, text in GOOD_AGAIN:
        if cid in ids(text):
            fails.append("false positive: %s fired on %s" % (cid, text.split("\n")[0]))
    prose = ids(PROSE)
    for cid in ("shell-from-request", "sql-interpolation", "debug-mode-on",
                "secret-in-source"):
        if cid in prose:
            fails.append("false positive: %s fired on prose only" % cid)

    print("appscan --selftest")
    print("-" * 64)
    print("%d bad fixtures, %d benign fixtures, 1 prose-only fixture"
          % (len(BAD) + len(BAD_AGAIN), len(GOOD) + len(GOOD_AGAIN)))
    if fails:
        for f in fails:
            print("FAIL " + f)
        print("-" * 64)
        print("SELFTEST FAILED. %d problem(s)." % len(fails))
        return 1
    print("-" * 64)
    print("SELFTEST PASSED. Every rule fires on its bug and on nothing else.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="source gate for generated apps")
    ap.add_argument("target", nargs="?", help="a .py file or an app folder to scan")
    ap.add_argument("--table", action="store_true",
                    help="print the gaps-in-full table under the findings")
    ap.add_argument("--markdown", action="store_true",
                    help="emit the table as markdown for the deck")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.target:
        ap.error("give me a file, or --selftest")
    try:
        found, problems, files = scan_app(a.target)
    except Unreadable as e:
        return incomplete([str(e)])
    if a.markdown:
        print(markdown_table(found))
        return incomplete(problems) if problems and not found else 0
    return report(a.target, found, show_table=a.table, problems=problems, files=files)


if __name__ == "__main__":
    sys.exit(main())
