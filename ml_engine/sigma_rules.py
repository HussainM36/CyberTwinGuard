"""
sigma_rules.py - a small Sigma rule engine for Sysmon events.

Reads Sigma YAML rules (https://github.com/SigmaHQ/sigma) and turns each one into a
Python check that runs on one Sysmon event (a dict of fields).

Sigma rules are licensed under the Detection Rule License (DRL) 1.1:
keep the rule author names when you show or ship alerts from them.

Supported: field modifiers contains / startswith / endswith / all / re (+i,m,s) /
cased / windash, wildcards (* ?), null, lists (OR), maps (AND), conditions with
and / or / not / parentheses / "1 of x*" / "all of x*" / "of them".
NOT supported (rule is skipped and counted): base64*, cidr, expand, fieldref, exists,
gt/lt, keyword-only searches, aggregations (count, near), non-Sysmon log sources.

Test:
    python sigma_rules.py --rules dataset/sigma/rules/windows/process_access
"""
import argparse
import fnmatch
import glob
import os
import re
from collections import Counter

import yaml

LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Sigma logsource category -> Sysmon EventID(s)
CAT2EID = {
    "process_creation": [1], "network_connection": [3], "driver_load": [6], "image_load": [7],
    "create_remote_thread": [8], "process_access": [10], "file_event": [11],
    "registry_add": [12], "registry_delete": [12], "registry_set": [13], "registry_rename": [14],
    "registry_event": [12, 13, 14], "create_stream_hash": [15], "pipe_created": [17, 18],
    "wmi_event": [19, 20, 21], "dns_query": [22], "file_delete": [23, 26],
    "process_tampering": [25],
}

SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "windash"}


class Unsupported(Exception):
    pass


# ------------------------------------------------------------------ values
def _wild_to_regex(s):
    """Sigma wildcard string -> regex text. * and ? are wildcards; \\* and \\? are literal."""
    out, i = [], 0
    while i < len(s):
        c, nxt = s[i], s[i + 1:i + 2]
        if c == "\\" and nxt in ("*", "?") and nxt != "":
            out.append(re.escape(nxt)); i += 2
        elif c == "\\" and nxt == "\\" and s[i + 2:i + 3] in ("*", "?") and s[i + 2:i + 3] != "":
            out.append(re.escape("\\")); i += 2
        elif c == "*":
            out.append(".*"); i += 1
        elif c == "?":
            out.append("."); i += 1
        else:
            out.append(re.escape(c)); i += 1
    return "".join(out)


_DASHES = ["-", "/", "\u2013", "\u2014", "\u2015"]


def _windash(v):
    idx = [m.start() for m in re.finditer(r"(?:(?<=\s)|^)-", v)]
    if not idx:
        return [v]
    out = []
    for d in _DASHES:
        s = list(v)
        for i in idx:
            s[i] = d
        out.append("".join(s))
    return out


def _value_matcher(mods, value):
    """Return f(field_value or None) -> bool for one rule value."""
    if value is None:
        return lambda x: x is None or x == ""
    if isinstance(value, bool):
        value = str(value).lower()
    value = str(value)

    if "re" in mods:
        fl = 0
        if "i" in mods: fl |= re.I
        if "m" in mods: fl |= re.M
        if "s" in mods: fl |= re.S
        try:
            rx = re.compile(value, fl)
        except re.error as e:
            raise Unsupported(f"bad regex ({e})")
        return lambda x: x is not None and rx.search(x) is not None

    fl = re.S | (0 if "cased" in mods else re.I)
    variants = _windash(value) if "windash" in mods else [value]
    rxs = []
    for v in variants:
        pat = _wild_to_regex(v)
        if "contains" in mods:
            pass
        elif "startswith" in mods:
            pat = "^" + pat
        elif "endswith" in mods:
            pat = pat + "$"
        else:
            pat = "^" + pat + "$"
        rxs.append(re.compile(pat, fl))
    return lambda x: x is not None and any(r.search(x) for r in rxs)


def _field_matcher(key, values):
    parts = key.split("|")
    field, mods = parts[0], parts[1:]
    for m in mods:
        if m not in SUPPORTED_MODS:
            raise Unsupported(f"modifier |{m}")
    if not isinstance(values, list):
        values = [values]
    fns = [_value_matcher(mods, v) for v in values]
    combine = all if "all" in mods else any

    def match(rec):
        v = rec.get(field)
        return combine(fn(v) for fn in fns)
    return match


def _compile_item(item):
    if isinstance(item, dict):
        ms = [_field_matcher(k, v) for k, v in item.items()]
        return lambda rec: all(m(rec) for m in ms)
    if isinstance(item, list) and item and all(isinstance(x, dict) for x in item):
        subs = [_compile_item(x) for x in item]
        return lambda rec: any(s(rec) for s in subs)
    raise Unsupported("keyword-only search")


# ------------------------------------------------------------------ condition
def _or(a, b): return lambda rec: a(rec) or b(rec)
def _and(a, b): return lambda rec: a(rec) and b(rec)
def _not(a): return lambda rec: not a(rec)


def _compile_condition(cond, items):
    if "|" in cond:
        raise Unsupported("aggregation condition")
    toks = re.findall(r"\(|\)|[^\s()]+", cond)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def eat():
        t = toks[pos[0]]; pos[0] += 1
        return t

    def parse_or():
        left = parse_and()
        while peek() is not None and peek().lower() == "or":
            eat(); left = _or(left, parse_and())
        return left

    def parse_and():
        left = parse_not()
        while peek() is not None and peek().lower() == "and":
            eat(); left = _and(left, parse_not())
        return left

    def parse_not():
        if peek() is not None and peek().lower() == "not":
            eat(); return _not(parse_not())
        return parse_atom()

    def parse_atom():
        if peek() is None:
            raise Unsupported("bad condition")
        t = eat()
        if t == "(":
            e = parse_or()
            if peek() != ")":
                raise Unsupported("missing )")
            eat(); return e
        if t.lower() in ("1", "all") and peek() is not None and peek().lower() == "of":
            eat()
            target = eat()
            names = list(items) if target.lower() == "them" else \
                [n for n in items if fnmatch.fnmatchcase(n, target)]
            if not names:
                raise Unsupported(f"no selection matches '{target}'")
            fns = [items[n] for n in names]
            if t.lower() == "1":
                return lambda rec: any(f(rec) for f in fns)
            return lambda rec: all(f(rec) for f in fns)
        if t in items:
            return items[t]
        raise Unsupported(f"unknown selection '{t}'")

    e = parse_or()
    if pos[0] != len(toks):
        raise Unsupported("trailing text in condition")
    return e


# ------------------------------------------------------------------ rules
class SigmaRule:
    def __init__(self, rid, title, level, mitre, tactic, eids, fn, file, author):
        self.id, self.title, self.level = rid, title, level
        self.mitre, self.tactic, self.eids = mitre, tactic, eids
        self.fn, self.file, self.author = fn, file, author

    def match(self, rec):
        try:
            return self.fn(rec)
        except Exception:
            return False


def _tags(tags):
    tags = tags or []
    mitre = [t[7:].upper() for t in tags if re.match(r"attack\.t\d{4}(\.\d{3})?$", t, re.I)]
    tac = [t[7:].replace("-", " ").title() for t in tags
           if t.startswith("attack.") and not re.match(r"attack\.[tsg]\d", t, re.I)]
    return mitre, (tac[0] if tac else "")


def load_rules(paths, min_level="medium"):
    """Returns (rules, skipped) where skipped is a Counter of reasons."""
    files = []
    skipped = Counter()
    for p in paths:
        if not os.path.exists(p):
            skipped[f"FOLDER NOT FOUND: {p}"] += 1      # a typo here used to be silent
        elif os.path.isfile(p):
            files.append(p)
        else:
            files += glob.glob(os.path.join(p, "**", "*.yml"), recursive=True)
    rules = []
    floor = LEVELS[min_level]
    for f in sorted(set(files)):
        try:
            with open(f, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except Exception:
            skipped["unreadable YAML"] += 1; continue
        if not isinstance(doc, dict) or "detection" not in doc:
            skipped["not a simple rule"] += 1; continue
        if doc.get("status") in ("deprecated", "unsupported"):
            skipped["deprecated"] += 1; continue
        level = str(doc.get("level", "medium")).lower()
        if LEVELS.get(level, 2) < floor:
            skipped["below min level"] += 1; continue
        ls = doc.get("logsource") or {}
        cat, service = ls.get("category"), ls.get("service")
        if ls.get("product") not in (None, "windows"):
            skipped["not windows"] += 1; continue
        if cat in CAT2EID:
            eids = CAT2EID[cat]
        elif service == "sysmon":
            eids = None                      # rule checks EventID itself
        else:
            skipped[f"log source not supported ({cat or service})"] += 1; continue
        try:
            det = doc["detection"]
            items = {k: _compile_item(v) for k, v in det.items() if k not in ("condition", "timeframe")}
            conds = det.get("condition")
            conds = conds if isinstance(conds, list) else [conds]
            fns = [_compile_condition(str(c), items) for c in conds]
        except Unsupported as e:
            skipped[f"unsupported: {e}"] += 1; continue
        fn = fns[0] if len(fns) == 1 else (lambda rec, fns=fns: any(g(rec) for g in fns))
        mitre, tactic = _tags(doc.get("tags"))
        rules.append(SigmaRule(str(doc.get("id", os.path.basename(f))), str(doc.get("title", "")), level,
                               mitre, tactic, eids, fn, f, str(doc.get("author", ""))))
    return rules, skipped


def index_rules(rules):
    """EventID -> list of rules (None key = rules that apply to any event)."""
    idx = {}
    for r in rules:
        for e in (r.eids or [None]):
            idx.setdefault(e, []).append(r)
    return idx


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", nargs="+", required=True)
    ap.add_argument("--min-level", default="medium", choices=list(LEVELS))
    a = ap.parse_args()
    rules, skipped = load_rules(a.rules, a.min_level)
    print(f"loaded {len(rules)} rules; skipped {sum(skipped.values())}")
    for reason, n in skipped.most_common(12):
        print(f"  {n:4d}  {reason}")