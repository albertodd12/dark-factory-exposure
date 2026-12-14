#!/usr/bin/env python3
"""Exposure service, stage 4. Python standard library only.

Event-sourced: every completed idempotent request is appended to a JSONL
log on disk (fsync before responding), so state, idempotency records and
exposure history survive a container restart. Derived views (deployments,
exposures, summary) are computed from the recorded events.
"""
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qsl

STAGE = 4
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
LOG_PATH = os.path.join(DATA_DIR, "state.jsonl")

PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
NUM_RE = re.compile(r"^(0|[1-9][0-9]{0,8})$")

LOCK = threading.RLock()


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        self.status = status
        self.code = code
        self.message = message or code


def err(status, code, message=""):
    raise ApiError(status, code, message)


def is_int(v):
    return type(v) is int


ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def _num(text):
    return int(text) if NUM_RE.match(text) else None


def parse_version(text, eco="plain"):
    """Canonical equality key for a version, or None if invalid."""
    if not isinstance(text, str) or not text or len(text) > 64:
        return None
    if eco == "plain":
        parts = text.split(".")
        if len(parts) != 3:
            return None
        out = []
        for part in parts:
            n = _num(part)
            if n is None:
                return None
            out.append(n)
        return tuple(out)
    if eco == "wren":
        core_pre, plus, build = text.partition("+")
        if plus:
            if not build or any(not re.fullmatch(r"[0-9A-Za-z-]+", i) for i in build.split(".")):
                return None
        core, dash, pre = core_pre.partition("-")
        parts = core.split(".")
        if len(parts) != 3:
            return None
        nums = []
        for part in parts:
            n = _num(part)
            if n is None:
                return None
            nums.append(n)
        pre_key = None
        if dash:
            if not pre:
                return None
            ids = []
            for ident in pre.split("."):
                if not re.fullmatch(r"[0-9A-Za-z-]+", ident):
                    return None
                if ident.isdigit():
                    n = _num(ident)
                    if n is None:
                        return None
                    ids.append((0, n))
                else:
                    ids.append((1, ident))
            pre_key = tuple(ids)
        return (tuple(nums), pre_key)
    if eco == "heron":
        m = re.fullmatch(r"(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+){0,4})"
                         r"(?:(a|b|rc)([0-9]+)|\.(post|dev)([0-9]+))?", text)
        if not m:
            return None
        epoch = 0
        if m.group(1) is not None:
            epoch = _num(m.group(1))
            if epoch is None:
                return None
        release = []
        for part in m.group(2).split("."):
            n = _num(part)
            if n is None:
                return None
            release.append(n)
        while release and release[-1] == 0:
            release.pop()
        kind, num = "", 0
        if m.group(3):
            kind, num = m.group(3), _num(m.group(4))
        elif m.group(5):
            kind, num = m.group(5), _num(m.group(6))
        if num is None:
            return None
        return (epoch, tuple(release), kind, num)
    if eco == "crane":
        epoch = 0
        rest = text
        if ":" in text:
            ep, _, rest = text.partition(":")
            epoch = _num(ep)
            if epoch is None or ":" in rest:
                return None
        upstream, dash, revision = rest.partition("-")
        if not upstream or not upstream[0].isdigit():
            return None
        if dash and not revision:
            return None
        for part in (upstream, revision if dash else "0"):
            if not re.fullmatch(r"[0-9A-Za-z.+~]+", part):
                return None
            if any(len(run) > 9 for run in re.findall(r"[0-9]+", part)):
                return None
        return (epoch, _crane_norm(upstream), _crane_norm(revision if dash else "0"))
    return None


def _crane_runs(part):
    runs = []
    i = 0
    while i < len(part):
        j = i
        while j < len(part) and not part[j].isdigit():
            j += 1
        nondigit = part[i:j]
        k = j
        while k < len(part) and part[k].isdigit():
            k += 1
        digit = int(part[j:k]) if k > j else 0
        runs.append((nondigit, digit))
        i = k
    if not runs:
        runs = [("", 0)]
    return runs


def _crane_norm(part):
    runs = _crane_runs(part)
    while runs and runs[-1] == ("", 0):
        runs.pop()
    return tuple(runs)


def _crane_nondigit_cmp(a, b):
    def rank(ch):
        if ch is None:
            return 1
        if ch == "~":
            return 0
        if ch == ".":
            return 1000
        if ch == "+":
            return 1001
        return 2 + ord(ch)
    for i in range(max(len(a), len(b))):
        ca = a[i] if i < len(a) else None
        cb = b[i] if i < len(b) else None
        if rank(ca) != rank(cb):
            return -1 if rank(ca) < rank(cb) else 1
    return 0


def _crane_part_cmp(a, b):
    ra, rb = _crane_runs(a), _crane_runs(b)
    for i in range(max(len(ra), len(rb))):
        na, da = ra[i] if i < len(ra) else ("", 0)
        nb, db = rb[i] if i < len(rb) else ("", 0)
        c = _crane_nondigit_cmp(na, nb)
        if c:
            return c
        if da != db:
            return -1 if da < db else 1
    return 0


def vcmp(eco, a, b):
    """Compare two valid version texts in an ecosystem: -1, 0 or 1."""
    ka, kb = parse_version(a, eco), parse_version(b, eco)
    if ka == kb:
        return 0
    if eco == "plain":
        return -1 if ka < kb else 1
    if eco == "wren":
        if ka[0] != kb[0]:
            return -1 if ka[0] < kb[0] else 1
        pa, pb = ka[1], kb[1]
        if pa is None:
            return 1
        if pb is None:
            return -1
        for ia, ib in zip(pa, pb):
            if ia == ib:
                continue
            if ia[0] == 0 and ib[0] == 0:
                return -1 if ia[1] < ib[1] else 1
            if ia[0] == 1 and ib[0] == 1:
                return -1 if ia[1] < ib[1] else 1
            return 1 if ia[0] == 0 else -1  # numeric is newer than alphanumeric
        return -1 if len(pa) < len(pb) else 1
    if eco == "heron":
        if ka[0] != kb[0]:
            return -1 if ka[0] < kb[0] else 1
        ra, rb = ka[1], kb[1]
        for i in range(max(len(ra), len(rb))):
            va = ra[i] if i < len(ra) else 0
            vb = rb[i] if i < len(rb) else 0
            if va != vb:
                return -1 if va < vb else 1
        order = {"dev": 0, "a": 1, "b": 2, "rc": 3, "": 4, "post": 5}
        if order[ka[2]] != order[kb[2]]:
            return -1 if order[ka[2]] < order[kb[2]] else 1
        return -1 if ka[3] < kb[3] else 1
    # crane
    if ka[0] != kb[0]:
        return -1 if ka[0] < kb[0] else 1
    def split_epoch(text):
        rest = text.partition(":")[2] if ":" in text else text
        up, dash, rev = rest.partition("-")
        return up, (rev if dash else "0")
    ua, ra = split_epoch(a)
    ub, rb = split_epoch(b)
    c = _crane_part_cmp(ua, ub)
    if c:
        return c
    return _crane_part_cmp(ra, rb)


def valid_ecosystem(v):
    return v in ECOSYSTEMS


def eco_of(body):
    eco = body.get("ecosystem", "plain")
    if not valid_ecosystem(eco):
        err(422, "validation_failed", "ecosystem")
    return eco


def valid_package(name):
    return isinstance(name, str) and bool(PKG_RE.match(name))


def valid_id(v):
    return isinstance(v, str) and bool(ID_RE.match(v))


def valid_token(v):
    return isinstance(v, str) and len(v) > 0


def check_fields(body, required, optional=()):
    if not isinstance(body, dict):
        err(422, "validation_failed", "body must be an object")
    keys = set(body.keys())
    if not set(required).issubset(keys) or not keys.issubset(set(required) | set(optional)):
        err(422, "validation_failed", "unexpected or missing field")


def check_day(body):
    day = body.get("day")
    if not is_int(day) or day < 0:
        err(422, "validation_failed", "day must be an integer >= 0")
    return day


def check_windows(v):
    if not isinstance(v, list) or not v:
        err(422, "validation_failed", "windows")
    if any(not is_int(x) or x < 0 or x > 6 for x in v) or len(set(v)) != len(v):
        err(422, "validation_failed", "windows")
    return list(v)


def check_criticality(v):
    if not is_int(v) or v < 1 or v > 5:
        err(422, "validation_failed", "criticality")
    return v


def check_range(r, eco="plain"):
    if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
        err(422, "validation_failed", "range")
    lo, hi = r["introduced"], r["fixed"]
    for v in (lo, hi):
        if v is not None and parse_version(v, eco) is None:
            err(422, "validation_failed", "range bound")
    if lo is not None and hi is not None and vcmp(eco, lo, hi) >= 0:
        err(422, "validation_failed", "range order")
    return {"introduced": lo, "fixed": hi}


def check_ranges(v, eco="plain"):
    if not isinstance(v, list) or not (1 <= len(v) <= 10):
        err(422, "validation_failed", "ranges")
    return [check_range(r, eco) for r in v]


def in_range(version, eco, r):
    lo, hi = r["introduced"], r["fixed"]
    if lo is not None and vcmp(eco, version, lo) < 0:
        return False
    if hi is not None and vcmp(eco, version, hi) >= 0:
        return False
    return True


def in_any_range(version, eco, ranges):
    return any(in_range(version, eco, r) for r in ranges)


def fixby_days(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


# ---------------------------------------------------------------- state

class State:
    def __init__(self):
        self.reset_base = None      # validated reset document
        self.events = []            # accepted mutations, in acceptance order
        self.idem = {}              # (caller, key) -> record
        self.highest_day = 0
        self.seq = 0
        self.import_floor = 0

    # derived indexes, rebuilt from base + events
    def derive(self, events=None):
        base = self.reset_base
        teams = [t["team_id"] for t in base["teams"]]
        deployments = {}
        for d in base["deployments"]:
            deployments[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": {}, "last_scan_day": None, "scans": [], "changes": [], "freezes": [],
            }
        tokens = {}          # token -> caller identity string
        token_history = set()
        for t in base["teams"]:
            tokens[t["token"]] = "team:" + t["team_id"]
            token_history.add(t["token"])
        for role in ("feed", "scanner", "ops"):
            tokens[base[role + "_token"]] = role
            token_history.add(base[role + "_token"])
        releases = {}        # (ecosystem, package, version_key) -> record
        releases_by_pkg = {} # (ecosystem, package) -> [record]
        yanked = set()       # (ecosystem, package, version_key)
        advisories = {}      # id -> record
        plans = {}           # day -> plan record
        acceptances = []
        for ev in (self.events if events is None else events):
            kind = ev["kind"]
            if kind == "release":
                eco = ev.get("ecosystem", "plain")
                rec = {"ecosystem": eco, "package": ev["package"],
                       "version": ev["version"], "day": ev["day"],
                       "requires": ev.get("requires", [])}
                releases[(eco, ev["package"], parse_version(ev["version"], eco))] = rec
                releases_by_pkg.setdefault((eco, ev["package"]), []).append(rec)
            elif kind == "yank":
                eco = ev.get("ecosystem", "plain")
                yanked.add((eco, ev["package"], parse_version(ev["version"], eco)))
            elif kind == "freeze":
                deployments[ev["deployment_id"]]["freezes"].append(ev)
            elif kind == "advisory":
                advisories[ev["advisory_id"]] = {
                    "advisory_id": ev["advisory_id"],
                    "ecosystem": ev.get("ecosystem", "plain"), "package": ev["package"],
                    "ranges": ev["ranges"], "severity": ev["severity"],
                    "likelihood": ev["likelihood"], "published_day": ev["day"],
                    "exploited_day": None, "seq": ev.get("seq", 0),
                    "amended_day": None, "withdrawn_day": None,
                    "events": [(ev["day"], ev.get("seq", 0), "publish", ev)],
                }
            elif kind == "exploited":
                advisories[ev["advisory_id"]]["exploited_day"] = ev.get("since", ev["day"])
            elif kind == "amendment":
                adv = advisories[ev["advisory_id"]]
                if "ranges" in ev:
                    adv["ranges"] = ev["ranges"]
                if "severity" in ev:
                    adv["severity"] = ev["severity"]
                adv["amended_day"] = ev["day"]
                adv["events"].append((ev["day"], ev.get("seq", 0), "amendment", ev))
            elif kind == "withdrawal":
                adv = advisories[ev["advisory_id"]]
                adv["withdrawn_day"] = ev["day"]
                adv["events"].append((ev["day"], ev.get("seq", 0), "withdrawal", ev))
            elif kind == "acceptance":
                acceptances.append(ev)
            elif kind == "scan":
                dep = deployments[ev["deployment_id"]]
                dep["scans"].append(ev)
                latest = max(dep["scans"], key=lambda e: (e["day"], e.get("seq", 0)))
                dep["packages"] = {(p.get("ecosystem", "plain"), p["package"]): p["version"]
                                   for p in latest["packages"]}
                dep["last_scan_day"] = max(e["day"] for e in dep["scans"])
            elif kind == "change":
                dep = deployments[ev["deployment_id"]]
                dep["changes"].append(ev)
                if "criticality" in ev:
                    dep["criticality"] = ev["criticality"]
                if "windows" in ev:
                    dep["windows"] = list(ev["windows"])
            elif kind == "token":
                caller = ev["caller"]
                for tok, who in list(tokens.items()):
                    if who == caller:
                        del tokens[tok]
                tokens[ev["token"]] = caller
                token_history.add(ev["token"])
            elif kind == "plan":
                plans[ev["day"]] = ev
        from functools import cmp_to_key
        for (eco, _pkg), lst in releases_by_pkg.items():
            lst.sort(key=cmp_to_key(lambda a, b: vcmp(eco, a["version"], b["version"])))
        return {
            "teams": teams, "deployments": deployments, "tokens": tokens,
            "token_history": token_history, "releases": releases,
            "releases_by_pkg": releases_by_pkg, "advisories": advisories, "yanked": yanked,
            "acceptances": acceptances,
            "plans": plans,
        }


STATE = State()
DERIVED = None


def rebuild():
    global DERIVED
    DERIVED = STATE.derive() if STATE.reset_base is not None else None


def persist(record):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
        f.flush()
        os.fsync(f.fileno())


def load():
    if not os.path.exists(LOG_PATH):
        return
    with open(LOG_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            apply_record(rec, persist_it=False)
    rebuild()


def apply_record(rec, persist_it=True):
    """Apply a log record: reset / import / completed idempotent request."""
    if rec["type"] in ("reset", "import"):
        STATE.reset_base = rec["base"]
        STATE.events = rec.get("events", [])
        STATE.idem = {}
        for r in rec.get("idem", []):
            STATE.idem[(r["caller"], r["key"])] = r
        STATE.highest_day = rec.get("highest_day", 0)
        STATE.seq = rec.get("seq", len(STATE.events))
        STATE.import_floor = rec.get("import_floor", 0)
    elif rec["type"] == "request":
        if rec.get("event") is not None:
            STATE.events.append(rec["event"])
            STATE.seq = max(STATE.seq, rec["event"].get("seq", 0))
        if rec.get("idem") is not None:
            r = rec["idem"]
            STATE.idem[(r["caller"], r["key"])] = r
        if rec.get("highest_day") is not None:
            STATE.highest_day = max(STATE.highest_day, rec["highest_day"])
    if persist_it:
        persist(rec)
    rebuild()


# ---------------------------------------------------------------- exposures

def exposure_opened_day(dep, adv):
    """Day the currently-open exposure opened. Moments are ordered by
    (day, acceptance order); holds is evaluated after each scan or
    advisory event."""
    moments = []
    for ev in dep["scans"]:
        moments.append((ev["day"], ev.get("seq", 0), "scan", ev))
    for day, seq, kind, ev in adv.get("events", [(adv["published_day"], adv.get("seq", 0), "publish", adv)]):
        moments.append((day, seq, kind, ev))
    moments.sort(key=lambda m: (m[0], m[1]))
    running = {}
    published = False
    withdrawn = False
    ranges = adv["ranges"]
    opened = None
    holding = False
    for day, seq, kind, ev in moments:
        if kind == "scan":
            running = {(p.get("ecosystem", "plain"), p["package"]): p["version"]
                       for p in ev["packages"]}
        elif kind == "publish":
            published = True
            ranges = ev["ranges"]
        elif kind == "amendment":
            if "ranges" in ev:
                ranges = ev["ranges"]
        elif kind == "withdrawal":
            withdrawn = True
        key = (adv["ecosystem"], adv["package"])
        now = (published and not withdrawn and key in running
               and in_any_range(running[key], adv["ecosystem"], ranges))
        if now and not holding:
            opened = day
        holding = now
    return opened


def release_rec(view, eco, pkg, version):
    return view["releases"].get((eco, pkg, parse_version(version, eco)))


def compute_via(view, dep):
    """(eco,pkg) -> sorted top-level package names reaching it."""
    edges = {}
    incoming = set()
    for (eco, pkg), version in dep["packages"].items():
        rec = release_rec(view, eco, pkg, version)
        targets = []
        if rec:
            for req in rec.get("requires", []):
                key = (eco, req["package"])
                if key in dep["packages"]:
                    targets.append(key)
                    incoming.add(key)
        edges[(eco, pkg)] = targets
    top = [k for k in dep["packages"] if k not in incoming]
    via = {}
    for start in top:
        seen = set()
        stack = [start]
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            via.setdefault(node, set()).add(start[1])
            stack.extend(edges.get(node, []))
    return {k: sorted(v) for k, v in via.items()}


def open_exposures(view, day_read):
    """All open exposures in (deployment_id, advisory_id) order."""
    adv_by_pkg = {}
    for adv in view["advisories"].values():
        adv_by_pkg.setdefault((adv["ecosystem"], adv["package"]), []).append(adv)
    out = []
    for dep_id in sorted(view["deployments"]):
        dep = view["deployments"][dep_id]
        rows = []
        via_map = compute_via(view, dep)
        for (eco, pkg), version in dep["packages"].items():
            for adv in adv_by_pkg.get((eco, pkg), []):
                if adv.get("withdrawn_day") is None and in_any_range(version, eco, adv["ranges"]):
                    opened = exposure_opened_day(dep, adv)
                    fix_by = opened + fixby_days(adv["severity"])
                    accepted_until = None
                    for acc in view.get("acceptances", []):
                        if (acc["deployment_id"] == dep_id
                                and acc["advisory_id"] == adv["advisory_id"]
                                and acc["day"] <= day_read <= acc["until"]):
                            if accepted_until is None or acc["until"] > accepted_until:
                                accepted_until = acc["until"]
                    rows.append({
                        "deployment_id": dep_id, "advisory_id": adv["advisory_id"],
                        "ecosystem": eco, "package": pkg, "version": version, "opened_day": opened,
                        "fix_by": fix_by, "via": via_map.get((eco, pkg), []),
                        "exploited": adv["exploited_day"] is not None,
                        "overdue": day_read > fix_by and accepted_until is None,
                        "accepted_until": accepted_until,
                        "_adv": adv, "_dep": dep,
                    })
        rows.sort(key=lambda r: r["advisory_id"])
        out.extend(rows)
    return out


def public_exposure(row):
    return {k: row[k] for k in ("deployment_id", "advisory_id", "ecosystem", "package", "version", "via",
                                 "opened_day", "fix_by", "exploited", "overdue", "accepted_until")}


def weight(row, day):
    if row.get("accepted_until") is not None:
        return 0
    adv, dep = row["_adv"], row["_dep"]
    w = dep["criticality"] * adv["severity"]
    if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
        w *= 10
    if day > row["fix_by"]:
        w *= 5
    return w


def public_deployment(dep):
    return {
        "deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
        "criticality": dep["criticality"], "windows": list(dep["windows"]),
        "packages": [{"ecosystem": eco, "package": p, "version": dep["packages"][(eco, p)]}
                     for (eco, p) in sorted(dep["packages"])],
        "last_scan_day": dep["last_scan_day"],
    }


def public_advisory(adv):
    return {
        "advisory_id": adv["advisory_id"], "ecosystem": adv["ecosystem"],
        "package": adv["package"],
        "ranges": adv["ranges"], "severity": adv["severity"],
        "likelihood": adv["likelihood"], "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
        "amended_day": adv.get("amended_day"), "withdrawn_day": adv.get("withdrawn_day"),
    }


# ---------------------------------------------------------------- planner

def _req_violations(view, dep, upgrades):
    """List of (kind, data) requirement violations for a dep upgrade set.
    upgrades: {(eco,pkg): version}. Empty list means rule 3 holds."""
    violations = []
    def after_version(key):
        return upgrades.get(key, dep["packages"].get(key))
    for (eco, pkg), version in upgrades.items():
        rec = release_rec(view, eco, pkg, version)
        for req in (rec.get("requires", []) if rec else []):
            key = (eco, req["package"])
            if key not in dep["packages"]:
                violations.append(("missing", key, req))
            elif not in_range(after_version(key), eco, req["range"]):
                violations.append(("range", key, req))
    for (eco, pkg), current in dep["packages"].items():
        effective = upgrades.get((eco, pkg), current)
        rec = release_rec(view, eco, pkg, effective)
        for req in (rec.get("requires", []) if rec else []):
            key = (eco, req["package"])
            if key in upgrades and not in_range(upgrades[key], eco, req["range"]):
                violations.append(("on", (eco, pkg), key, req))
    return violations


def _candidate_sets(view, dep, seed_key, seed_version, day):
    """Feasible upgrade sets for one deployment starting from a seed
    upgrade, found by expanding requirement violations with companion
    upgrades. Returns list of dicts {(eco,pkg): version}."""
    results = []
    seen_states = set()
    stack = [{seed_key: seed_version}]
    nodes = 0
    while stack and nodes < 400:
        upgrades = stack.pop()
        nodes += 1
        state_key = tuple(sorted(upgrades.items()))
        if state_key in seen_states:
            continue
        seen_states.add(state_key)
        violations = _req_violations(view, dep, upgrades)
        if not violations:
            results.append(dict(upgrades))
            continue
        if len(upgrades) >= 8:
            continue
        kind = violations[0][0]
        if kind == "missing":
            continue
        if kind == "range":
            _, key, req = violations[0]
            if key in upgrades:
                continue
            eco, pkg = key
            current = dep["packages"][key]
            options = [rel["version"] for rel in view["releases_by_pkg"].get(key, [])
                       if vcmp(eco, rel["version"], current) > 0
                       and in_range(rel["version"], eco, req["range"])
                       and (eco, pkg, parse_version(rel["version"], eco)) not in view["yanked"]]
            for version in options[:6]:
                stack.append({**upgrades, key: version})
        else:  # requirement on an upgraded package, from pkg R
            _, rkey, key, req = violations[0]
            if rkey in upgrades:
                continue
            eco, pkg = rkey
            current = dep["packages"][rkey]
            options = []
            for rel in view["releases_by_pkg"].get(rkey, []):
                if vcmp(eco, rel["version"], current) <= 0:
                    continue
                if (eco, pkg, parse_version(rel["version"], eco)) in view["yanked"]:
                    continue
                reqs = [r for r in rel.get("requires", []) if r["package"] == key[1]]
                if not reqs or in_range(upgrades[key], eco, reqs[0]["range"]):
                    options.append(rel["version"])
            for version in options[:6]:
                stack.append({**upgrades, rkey: version})
    # fewest upgrades first, then oldest versions
    results.sort(key=lambda u: (len(u), sorted(u.items())))
    return results[:8]


def plan_upgrades(view, day, slots):
    """Greedy over feasible per-deployment upgrade sets (rule 3 with
    requirements). Score is net risk closed weighted by days until the
    next window, per marginal slot (non-plain groups share slots).
    Continues while a feasible set closing an open exposure fits."""
    exposures = open_exposures(view, day)
    by_dep_pkg = {}
    for row in exposures:
        by_dep_pkg.setdefault((row["deployment_id"], row["ecosystem"], row["package"]), []).append(row)
    adv_by_pkg = {}
    for adv in view["advisories"].values():
        adv_by_pkg.setdefault((adv["ecosystem"], adv["package"]), []).append(adv)

    def frozen(dep):
        return any(f["from"] <= day <= f["until"] for f in dep["freezes"])

    def next_window_gap(dep):
        for gap in range(1, 8):
            if (day + gap) % 7 in dep["windows"]:
                return gap
        return 7

    def set_score(dep_id, upgrades):
        dep = view["deployments"][dep_id]
        gap = next_window_gap(dep)
        total = 0
        closes = False
        for (eco, pkg), version in upgrades.items():
            current = dep["packages"][(eco, pkg)]
            rows = by_dep_pkg.get((dep_id, eco, pkg), [])
            closed = [r for r in rows if not in_any_range(version, eco, r["_adv"]["ranges"])]
            if any(r.get("accepted_until") is None for r in closed):
                closes = True
            benefit = sum(weight(r, day) for r in closed)
            for adv in adv_by_pkg.get((eco, pkg), []):
                if in_any_range(version, eco, adv["ranges"]) and not in_any_range(current, eco, adv["ranges"]):
                    benefit -= dep["criticality"] * adv["severity"] * (
                        10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1)
            total += benefit * gap
            for r in closed:
                if day <= r["fix_by"] < day + gap:
                    total += weight(r, day) * 2
        return closes, total

    chosen = {}        # (dep_id, eco, pkg) -> version
    paid_groups = set()
    remaining = slots
    while True:
        best = None  # (score_per_slot, score, dep_id, upgrades, marginal_cost)
        dep_ids = sorted({d for (d, _e, _p) in by_dep_pkg})
        for dep_id in dep_ids:
            dep = view["deployments"][dep_id]
            if day % 7 not in dep["windows"] or frozen(dep):
                continue
            seeds = []
            for (d, eco, pkg), rows in by_dep_pkg.items():
                if d != dep_id or (dep_id, eco, pkg) in chosen:
                    continue
                current = dep["packages"][(eco, pkg)]
                versions = []
                for rel in view["releases_by_pkg"].get((eco, pkg), []):
                    if vcmp(eco, rel["version"], current) <= 0:
                        continue
                    if (eco, pkg, parse_version(rel["version"], eco)) in view["yanked"]:
                        continue
                    if any(not in_any_range(rel["version"], eco, r["_adv"]["ranges"]) for r in rows):
                        versions.append(rel["version"])
                # oldest closing, newest, and a middle option
                picks = []
                for v in (versions[:1] + versions[-1:] + versions[len(versions)//2:len(versions)//2+1]):
                    if v not in picks:
                        picks.append(v)
                for v in picks:
                    seeds.append(((eco, pkg), v))
            seen_sets = set()
            for seed_key, seed_version in seeds:
                for upgrades in _candidate_sets(view, dep, seed_key, seed_version, day):
                    if any((dep_id, eco, pkg) in chosen for (eco, pkg) in upgrades):
                        continue
                    skey = tuple(sorted(upgrades.items()))
                    if skey in seen_sets:
                        continue
                    seen_sets.add(skey)
                    closes, score = set_score(dep_id, upgrades)
                    if not closes:
                        continue
                    cost = 0
                    for (eco, pkg), version in upgrades.items():
                        if eco == "plain":
                            cost += 1
                        elif (eco, pkg, parse_version(version, eco)) not in paid_groups:
                            cost += 1
                    if cost > remaining:
                        continue
                    per_slot = score / cost if cost else float("inf")
                    cand = (per_slot, score, dep_id, upgrades, cost)
                    if best is None or (cand[0], cand[1]) > (best[0], best[1]):
                        best = cand
        if best is None:
            break
        _, _, dep_id, upgrades, cost = best
        for (eco, pkg), version in upgrades.items():
            chosen[(dep_id, eco, pkg)] = version
            if eco != "plain":
                paid_groups.add((eco, pkg, parse_version(version, eco)))
        remaining -= cost
    return [{"deployment_id": d, "ecosystem": eco, "package": pkg, "version": v}
            for (d, eco, pkg), v in sorted(chosen.items())]


# ---------------------------------------------------------------- validation of reset/import

def validate_reset(body):
    check_fields(body, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        err(422, "validation_failed", "teams/deployments")
    team_ids = set()
    tokens = set()
    for t in teams:
        check_fields(t, ["team_id", "token"])
        if not valid_id(t["team_id"]) or t["team_id"] in team_ids:
            err(422, "validation_failed", "team_id")
        if not valid_token(t["token"]) or t["token"] in tokens:
            err(422, "validation_failed", "token")
        team_ids.add(t["team_id"])
        tokens.add(t["token"])
    for role in ("feed_token", "scanner_token", "ops_token"):
        if not valid_token(body[role]) or body[role] in tokens:
            err(422, "validation_failed", role)
        tokens.add(body[role])
    dep_ids = set()
    for d in deployments:
        check_fields(d, ["deployment_id", "team_id", "criticality", "windows"])
        if not valid_id(d["deployment_id"]) or d["deployment_id"] in dep_ids:
            err(422, "validation_failed", "deployment_id")
        if d["team_id"] not in team_ids:
            err(422, "validation_failed", "deployment team")
        check_criticality(d["criticality"])
        check_windows(d["windows"])
        dep_ids.add(d["deployment_id"])
    return body


def export_document():
    return {
        "format": "exposure-export",
        "stage": STAGE,
        "base": STATE.reset_base,
        "events": STATE.events,
        "idem": list(STATE.idem.values()),
        "highest_day": STATE.highest_day,
        "seq": STATE.seq,
        "import_floor": STATE.import_floor,
    }


def validate_import(body):
    if not isinstance(body, dict) or body.get("format") != "exposure-export":
        err(422, "validation_failed", "not an export document")
    if body.get("stage") not in (1, 2, 3, STAGE):
        err(422, "validation_failed", "stage mismatch")
    try:
        validate_reset(body["base"])
        events = body["events"]
        idem = body["idem"]
        highest = body["highest_day"]
        seq = body["seq"]
        if not isinstance(events, list) or not isinstance(idem, list):
            raise ValueError
        if not is_int(highest) or highest < 0 or not is_int(seq) or seq < 0:
            raise ValueError
        for ev in events:
            if not isinstance(ev, dict) or "kind" not in ev or "day" not in ev:
                raise ValueError
        for r in idem:
            for k in ("caller", "key", "path", "body", "status", "response"):
                if k not in r:
                    raise ValueError
        floor = body.get("import_floor", 0)
        if not is_int(floor) or floor < 0:
            raise ValueError
        body["import_floor"] = floor
        # dry-run derivation to catch structurally broken documents
        probe = State()
        probe.reset_base = body["base"]
        probe.events = events
        probe.derive()
    except ApiError:
        raise
    except Exception:
        err(422, "validation_failed", "broken export document")
    return body


# ---------------------------------------------------------------- HTTP layer

class Ctx:
    def __init__(self, handler, path, query, body_raw):
        self.handler = handler
        self.path = path
        self.query = query          # dict name -> [values]
        self.body_raw = body_raw
        self.body = None
        self.caller = None          # identity string
        self.idem_key = None

    def parse_body(self):
        if self.body is not None:
            return self.body
        try:
            self.body = json.loads(self.body_raw.decode("utf-8")) if self.body_raw else None
        except Exception:
            err(422, "validation_failed", "malformed body")
        if not isinstance(self.body, dict):
            err(422, "validation_failed", "body must be an object")
        return self.body

    def authenticate(self, allowed):
        """allowed: set of caller kinds among feed/scanner/ops/team."""
        auth = self.handler.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        if not token or DERIVED is None or token not in DERIVED["tokens"]:
            err(401, "unauthenticated")
        self.caller = DERIVED["tokens"][token]
        kind = "team" if self.caller.startswith("team:") else self.caller
        if kind not in allowed:
            err(403, "forbidden")
        return self.caller

    def team_id(self):
        return self.caller[5:] if self.caller and self.caller.startswith("team:") else None


def query_one(ctx, name):
    vals = ctx.query.get(name)
    if vals is None:
        return None
    if len(vals) != 1:
        err(422, "validation_failed", name)
    return vals[0]


def check_query(ctx, allowed):
    for name in ctx.query:
        if name not in allowed:
            err(422, "validation_failed", "unknown query parameter")


def stale_check(day):
    if day < STATE.highest_day:
        err(409, "stale_time")


def next_seq():
    STATE.seq += 1
    return STATE.seq


# Each mutating handler returns (status, response_dict, event_or_None, day).
# It raises ApiError for refusals. The wrapper handles idempotency,
# persistence and highest_day.

def h_release(ctx):
    ctx.authenticate({"feed"})
    body = ctx.parse_body()
    check_fields(body, ["package", "version", "day"], ["ecosystem", "requires"])
    eco = eco_of(body)
    if not valid_package(body["package"]) or parse_version(body["version"], eco) is None:
        err(422, "validation_failed", "package/version")
    requires = check_requires(body.get("requires", []), eco, body["package"])
    day = check_day(body)
    clean = dict(body, ecosystem=eco, requires=requires)
    return clean, day, lambda: do_release(clean, day, eco)


def check_requires(v, eco, own_package):
    if not isinstance(v, list) or len(v) > 10:
        err(422, "validation_failed", "requires")
    seen = set()
    out = []
    for req in v:
        check_fields(req, ["package", "range"])
        if not valid_package(req["package"]) or req["package"] == own_package:
            err(422, "validation_failed", "requires package")
        if req["package"] in seen:
            err(422, "validation_failed", "requires duplicate")
        seen.add(req["package"])
        out.append({"package": req["package"], "range": check_range(req["range"], eco)})
    return out


def do_release(body, day, eco):
    stale_check(day)
    key = (eco, body["package"], parse_version(body["version"], eco))
    if key in DERIVED["releases"]:
        err(409, "already_released")
    ev = {"kind": "release", "ecosystem": eco, "package": body["package"],
          "version": body["version"], "day": day, "seq": next_seq(),
          "requires": body["requires"]}
    return 201, {"release": {"ecosystem": eco, "package": body["package"],
                             "version": body["version"], "day": day,
                             "requires": body["requires"]}}, ev


def h_advisory(ctx):
    ctx.authenticate({"feed"})
    body = ctx.parse_body()
    check_fields(body, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"],
                 ["ecosystem"])
    eco = eco_of(body)
    if not valid_id(body["advisory_id"]) or not valid_package(body["package"]):
        err(422, "validation_failed", "id/package")
    ranges = check_ranges(body["ranges"], eco)
    if not is_int(body["severity"]) or not (0 <= body["severity"] <= 100):
        err(422, "validation_failed", "severity")
    if not is_int(body["likelihood"]) or not (0 <= body["likelihood"] <= 1000):
        err(422, "validation_failed", "likelihood")
    day = check_day(body)
    clean = dict(body, ranges=ranges, ecosystem=eco)
    return clean, day, lambda: do_advisory(clean, day)


def do_advisory(body, day):
    stale_check(day)
    if body["advisory_id"] in DERIVED["advisories"]:
        err(409, "already_exists")
    ev = {"kind": "advisory", "advisory_id": body["advisory_id"],
          "ecosystem": body["ecosystem"], "package": body["package"],
          "ranges": body["ranges"], "severity": body["severity"],
          "likelihood": body["likelihood"], "day": day, "seq": next_seq()}
    adv = {"advisory_id": body["advisory_id"], "ecosystem": body["ecosystem"],
           "package": body["package"],
           "ranges": body["ranges"], "severity": body["severity"],
           "likelihood": body["likelihood"], "published_day": day, "exploited_day": None,
           "amended_day": None, "withdrawn_day": None}
    return 201, {"advisory": adv}, ev


def h_exploited(ctx, advisory_id):
    ctx.authenticate({"feed"})
    if advisory_id not in DERIVED["advisories"]:
        err(404, "not_found")
    body = ctx.parse_body()
    check_fields(body, ["day"], ["since"])
    day = check_day(body)
    if "since" in body and (not is_int(body["since"]) or not (0 <= body["since"] <= day)):
        err(422, "validation_failed", "since")
    return body, day, lambda: do_exploited(advisory_id, body, day)


def do_exploited(advisory_id, body, day):
    stale_check(day)
    adv = DERIVED["advisories"][advisory_id]
    if adv.get("withdrawn_day") is not None:
        err(409, "withdrawn")
    if adv["exploited_day"] is not None:
        err(409, "already_exploited")
    since = body.get("since", day)
    if since < adv["published_day"]:
        err(409, "before_publication")
    ev = {"kind": "exploited", "advisory_id": advisory_id, "day": day,
          "since": since, "seq": next_seq()}
    out = public_advisory(adv)
    out["exploited_day"] = since
    return 200, {"advisory": out}, ev


def h_amendment(ctx, advisory_id):
    ctx.authenticate({"feed"})
    adv = DERIVED["advisories"].get(advisory_id)
    if adv is None:
        err(404, "not_found")
    body = ctx.parse_body()
    check_fields(body, ["day"], ["ranges", "severity"])
    day = check_day(body)
    if "ranges" not in body and "severity" not in body:
        err(422, "validation_failed", "nothing to amend")
    clean = dict(body)
    if "ranges" in body:
        clean["ranges"] = check_ranges(body["ranges"], adv["ecosystem"])
    if "severity" in body and (not is_int(body["severity"]) or not (0 <= body["severity"] <= 100)):
        err(422, "validation_failed", "severity")
    return clean, day, lambda: do_amendment(advisory_id, clean, day)


def do_amendment(advisory_id, body, day):
    stale_check(day)
    adv = DERIVED["advisories"][advisory_id]
    if adv.get("withdrawn_day") is not None:
        err(409, "withdrawn")
    ev = {"kind": "amendment", "advisory_id": advisory_id, "day": day, "seq": next_seq()}
    out = public_advisory(adv)
    if "ranges" in body:
        ev["ranges"] = body["ranges"]
        out["ranges"] = body["ranges"]
    if "severity" in body:
        ev["severity"] = body["severity"]
        out["severity"] = body["severity"]
    out["amended_day"] = day
    return 200, {"advisory": out}, ev


def h_withdrawal(ctx, advisory_id):
    ctx.authenticate({"feed"})
    if advisory_id not in DERIVED["advisories"]:
        err(404, "not_found")
    body = ctx.parse_body()
    check_fields(body, ["day"])
    day = check_day(body)
    return body, day, lambda: do_withdrawal(advisory_id, day)


def do_withdrawal(advisory_id, day):
    stale_check(day)
    adv = DERIVED["advisories"][advisory_id]
    if adv.get("withdrawn_day") is not None:
        err(409, "withdrawn")
    ev = {"kind": "withdrawal", "advisory_id": advisory_id, "day": day, "seq": next_seq()}
    out = public_advisory(adv)
    out["withdrawn_day"] = day
    return 200, {"advisory": out}, ev


def h_acceptance(ctx):
    ctx.authenticate({"team", "ops"})
    body = ctx.parse_body()
    check_fields(body, ["deployment_id", "advisory_id", "until", "day"])
    if not valid_id(body["deployment_id"]) or not valid_id(body["advisory_id"]):
        err(422, "validation_failed", "ids")
    day = check_day(body)
    if not is_int(body["until"]) or body["until"] < day:
        err(422, "validation_failed", "until")
    return body, day, lambda: do_acceptance(ctx, body, day)


def do_acceptance(ctx, body, day):
    stale_check(day)
    dep_or_404(ctx, body["deployment_id"])
    rows = open_exposures(DERIVED, STATE.highest_day)
    if not any(r["deployment_id"] == body["deployment_id"]
               and r["advisory_id"] == body["advisory_id"] for r in rows):
        err(409, "not_exposed")
    ev = {"kind": "acceptance", "deployment_id": body["deployment_id"],
          "advisory_id": body["advisory_id"], "until": body["until"],
          "day": day, "seq": next_seq()}
    return 201, {"acceptance": {"deployment_id": body["deployment_id"],
                                "advisory_id": body["advisory_id"],
                                "from": day, "until": body["until"]}}, ev


def dep_or_404(ctx, deployment_id):
    dep = DERIVED["deployments"].get(deployment_id)
    if dep is None:
        err(404, "not_found")
    if ctx.team_id() is not None and dep["team_id"] != ctx.team_id():
        err(404, "not_found")
    return dep


def h_scan(ctx, deployment_id):
    ctx.authenticate({"scanner"})
    if deployment_id not in DERIVED["deployments"]:
        err(404, "not_found")
    body = ctx.parse_body()
    check_fields(body, ["day", "packages"])
    day = check_day(body)
    pkgs = body["packages"]
    if not isinstance(pkgs, list):
        err(422, "validation_failed", "packages")
    seen = set()
    for p in pkgs:
        check_fields(p, ["package", "version"], ["ecosystem"])
        eco = eco_of(p)
        if not valid_package(p["package"]) or parse_version(p["version"], eco) is None:
            err(422, "validation_failed", "package/version")
        if (eco, p["package"]) in seen:
            err(422, "validation_failed", "duplicate package")
        seen.add((eco, p["package"]))
    return body, day, lambda: do_scan(deployment_id, body, day)


def do_scan(deployment_id, body, day):
    if day < STATE.import_floor or day < STATE.highest_day - 14:
        err(409, "stale_time")
    for p in body["packages"]:
        eco = p.get("ecosystem", "plain")
        if (eco, p["package"], parse_version(p["version"], eco)) not in DERIVED["releases"]:
            err(409, "unknown_release")
    ev = {"kind": "scan", "deployment_id": deployment_id, "day": day,
          "packages": body["packages"], "seq": next_seq()}
    dep = dict(DERIVED["deployments"][deployment_id])
    scans = dep["scans"] + [ev]
    latest = max(scans, key=lambda e: (e["day"], e.get("seq", 0)))
    dep = {**dep,
           "packages": {(p.get("ecosystem", "plain"), p["package"]): p["version"]
                        for p in latest["packages"]},
           "last_scan_day": max(e["day"] for e in scans)}
    return 200, {"deployment": public_deployment(dep)}, ev


def h_change(ctx, deployment_id):
    ctx.authenticate({"ops"})
    if deployment_id not in DERIVED["deployments"]:
        err(404, "not_found")
    body = ctx.parse_body()
    check_fields(body, ["day"], ["criticality", "windows"])
    day = check_day(body)
    if "criticality" not in body and "windows" not in body:
        err(422, "validation_failed", "nothing to change")
    if "criticality" in body:
        check_criticality(body["criticality"])
    if "windows" in body:
        check_windows(body["windows"])
    return body, day, lambda: do_change(deployment_id, body, day)


def do_change(deployment_id, body, day):
    stale_check(day)
    ev = {"kind": "change", "deployment_id": deployment_id, "day": day, "seq": next_seq()}
    dep = {**DERIVED["deployments"][deployment_id]}
    if "criticality" in body:
        ev["criticality"] = body["criticality"]
        dep["criticality"] = body["criticality"]
    if "windows" in body:
        ev["windows"] = list(body["windows"])
        dep["windows"] = list(body["windows"])
    return 200, {"deployment": public_deployment(dep)}, ev


def h_token(ctx):
    ctx.authenticate({"ops"})
    body = ctx.parse_body()
    selectors = [k for k in ("team_id", "role", "feed", "scanner") if k in body]
    check_fields(body, ["token", "day"], ["team_id", "role", "feed", "scanner"])
    if len(selectors) != 1:
        err(422, "validation_failed", "exactly one selector")
    if not valid_token(body["token"]):
        err(422, "validation_failed", "token")
    day = check_day(body)
    sel = selectors[0]
    if sel == "team_id":
        if not valid_id(body["team_id"]):
            err(422, "validation_failed", "team_id")
        caller = "team:" + body["team_id"]
        echo = {"team_id": body["team_id"], "day": day}
    elif sel == "role":
        if body["role"] not in ("feed", "scanner"):
            err(422, "validation_failed", "role")
        caller = body["role"]
        echo = {"role": body["role"], "day": day}
    else:
        if body[sel] is not True:
            err(422, "validation_failed", sel)
        caller = sel
        echo = {sel: True, "day": day}
    return body, day, lambda: do_token(body, day, caller, echo)


def do_token(body, day, caller, echo):
    stale_check(day)
    if caller.startswith("team:") and caller[5:] not in DERIVED["teams"]:
        err(404, "not_found")
    if body["token"] in DERIVED["token_history"]:
        err(409, "token_taken")
    ev = {"kind": "token", "caller": caller, "token": body["token"],
          "day": day, "seq": next_seq()}
    return 200, {"token": echo}, ev


def h_plan(ctx):
    ctx.authenticate({"ops"})
    body = ctx.parse_body()
    check_fields(body, ["day", "slots"])
    day = check_day(body)
    if not is_int(body["slots"]) or not (0 <= body["slots"] <= 1000):
        err(422, "validation_failed", "slots")
    return body, day, lambda: do_plan(body, day)


def do_plan(body, day):
    stale_check(day)
    if day in DERIVED["plans"]:
        err(409, "already_planned")
    upgrades = plan_upgrades(DERIVED, day, body["slots"])
    ev = {"kind": "plan", "day": day, "slots": body["slots"],
          "upgrades": upgrades, "seq": next_seq()}
    return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": upgrades}}, ev


def h_yank(ctx):
    ctx.authenticate({"feed"})
    body = ctx.parse_body()
    check_fields(body, ["package", "version", "day"], ["ecosystem"])
    eco = eco_of(body)
    if not valid_package(body["package"]) or parse_version(body["version"], eco) is None:
        err(422, "validation_failed", "package/version")
    day = check_day(body)
    return body, day, lambda: do_yank(body, day, eco)


def do_yank(body, day, eco):
    stale_check(day)
    key = (eco, body["package"], parse_version(body["version"], eco))
    rel = DERIVED["releases"].get(key)
    if rel is None:
        err(409, "unknown_release")
    if key in DERIVED["yanked"]:
        err(409, "already_yanked")
    ev = {"kind": "yank", "ecosystem": eco, "package": body["package"],
          "version": rel["version"], "day": day, "seq": next_seq()}
    return 200, {"yank": {"ecosystem": eco, "package": body["package"],
                          "version": rel["version"], "day": day}}, ev


def h_freeze(ctx):
    ctx.authenticate({"team", "ops"})
    body = ctx.parse_body()
    check_fields(body, ["deployment_id", "from", "until", "day"])
    if not valid_id(body["deployment_id"]):
        err(422, "validation_failed", "deployment_id")
    day = check_day(body)
    for name in ("from", "until"):
        if not is_int(body[name]) or body[name] < 0:
            err(422, "validation_failed", name)
    if body["from"] < day or body["until"] < body["from"]:
        err(422, "validation_failed", "freeze range")
    return body, day, lambda: do_freeze(ctx, body, day)


def do_freeze(ctx, body, day):
    stale_check(day)
    dep_or_404(ctx, body["deployment_id"])
    ev = {"kind": "freeze", "deployment_id": body["deployment_id"],
          "from": body["from"], "until": body["until"], "day": day, "seq": next_seq()}
    return 201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"],
                            "until": body["until"], "day": day}}, ev


MUTATING = {
    ("POST", "/releases"): lambda ctx, m: h_release(ctx),
    ("POST", "/advisories"): lambda ctx, m: h_advisory(ctx),
    ("POST", "/tokens"): lambda ctx, m: h_token(ctx),
    ("POST", "/plans"): lambda ctx, m: h_plan(ctx),
    ("POST", "/yanks"): lambda ctx, m: h_yank(ctx),
    ("POST", "/freezes"): lambda ctx, m: h_freeze(ctx),
    ("POST", "/acceptances"): lambda ctx, m: h_acceptance(ctx),
}
MUTATING_PATTERNS = [
    (re.compile(r"^/advisories/([^/]+)/exploited$"), lambda ctx, m: h_exploited(ctx, m.group(1))),
    (re.compile(r"^/deployments/([^/]+)/scans$"), lambda ctx, m: h_scan(ctx, m.group(1))),
    (re.compile(r"^/deployments/([^/]+)/changes$"), lambda ctx, m: h_change(ctx, m.group(1))),
    (re.compile(r"^/advisories/([^/]+)/amendments$"), lambda ctx, m: h_amendment(ctx, m.group(1))),
    (re.compile(r"^/advisories/([^/]+)/withdrawal$"), lambda ctx, m: h_withdrawal(ctx, m.group(1))),
]


def run_mutating(ctx, prepare):
    """Order: token, permission, path ids, body (in prepare), repeated key,
    stale_time + state (in the prepared action)."""
    key = ctx.handler.headers.get("Idempotency-Key")
    try:
        body, day, action = prepare()
        if key is None or not (1 <= len(key) <= 200):
            err(422, "validation_failed", "Idempotency-Key")
        ctx.idem_key = key
        prior = STATE.idem.get((ctx.caller, key))
        if prior is not None:
            if prior["path"] == ctx.path and prior["body"] == body:
                return prior["status"], prior["response"]
            err(409, "idempotency_key_reuse")
        status, response, event = action()
    except ApiError as e:
        response = {"error": {"code": e.code, "message": e.message}}
        # store the refusal for idempotent replay once the caller is known
        # and a usable key was presented
        if ctx.caller is not None and key is not None and 1 <= len(key) <= 200:
            try:
                body = ctx.parse_body()
            except ApiError:
                body = None
            if body is not None and (ctx.caller, key) not in STATE.idem:
                rec = {"caller": ctx.caller, "key": key, "path": ctx.path,
                       "body": body, "status": e.status, "response": response}
                apply_record({"type": "request", "event": None, "idem": rec,
                              "highest_day": None})
        return e.status, response
    rec = {"caller": ctx.caller, "key": key, "path": ctx.path,
           "body": body, "status": status, "response": response}
    apply_record({"type": "request", "event": event, "idem": rec,
                  "highest_day": day if status in (200, 201) else None})
    return status, response


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Exposure dashboard</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#14202b}
table{border-collapse:collapse}td,th{border:1px solid #cbd5e1;padding:.35rem .6rem}
#dashboard-error{color:#b91c1c;font-weight:600}</style></head>
<body><h1>Exposure dashboard</h1>
<label>Ops token <input type="text" data-testid="dashboard-token"></label>
<button data-testid="dashboard-open">Open</button>
<button data-testid="dashboard-refresh">Refresh</button>
<p data-testid="dashboard-error" hidden></p>
<section id="fleet" hidden>
<h2>Summary</h2>
<ul>
<li>Day: <span data-testid="summary-day"></span></li>
<li>Open exposures: <span data-testid="summary-open-exposures"></span></li>
<li>Overdue: <span data-testid="summary-overdue"></span></li>
<li>Exploited open: <span data-testid="summary-exploited-open"></span></li>
<li>Risk: <span data-testid="summary-risk"></span></li>
</ul>
<label>Ecosystem <select data-testid="exposures-ecosystem">
<option value="">every ecosystem</option><option value="plain">plain</option>
<option value="wren">wren</option><option value="heron">heron</option>
<option value="crane">crane</option></select></label>
<table><thead><tr><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead>
<tbody data-testid="exposures"></tbody></table>
</section>
<script>
const $ = (id) => document.querySelector(`[data-testid="${id}"]`);
let opened = false;
async function load() {
  const token = $("dashboard-token").value;
  const eco = $("exposures-ecosystem").value;
  const headers = {Authorization: "Bearer " + token};
  try {
    const sres = await fetch("/summary", {headers});
    if (!sres.ok) throw new Error("not the ops token");
    const summary = await sres.json();
    const q = eco ? ("?limit=50&ecosystem=" + encodeURIComponent(eco)) : "?limit=50";
    const eres = await fetch("/exposures" + q, {headers});
    if (!eres.ok) throw new Error("not the ops token");
    const data = await eres.json();
    $("dashboard-error").hidden = true;
    $("summary-day").textContent = String(summary.day);
    $("summary-open-exposures").textContent = String(summary.open_exposures);
    $("summary-overdue").textContent = String(summary.overdue);
    $("summary-exploited-open").textContent = String(summary.exploited_open);
    $("summary-risk").textContent = String(summary.risk);
    const body = $("exposures");
    body.textContent = "";
    for (const e of data.exposures) {
      const row = document.createElement("tr");
      row.setAttribute("data-testid", `exposure-${e.deployment_id}/${e.advisory_id}`);
      const cells = [
        [`exposure-${e.deployment_id}/${e.advisory_id}-package`, `${e.ecosystem} ${e.package}`],
        [`exposure-${e.deployment_id}/${e.advisory_id}-version`, e.version],
        [`exposure-${e.deployment_id}/${e.advisory_id}-due`, String(e.fix_by)],
        [`exposure-${e.deployment_id}/${e.advisory_id}-state`,
         e.exploited ? "exploited" : (e.overdue ? "overdue" : "open")],
      ];
      for (const [tid, text] of cells) {
        const td = document.createElement("td");
        td.setAttribute("data-testid", tid);
        td.textContent = text;
        row.appendChild(td);
      }
      body.appendChild(row);
    }
    document.getElementById("fleet").hidden = false;
    opened = true;
  } catch (err) {
    document.getElementById("fleet").hidden = true;
    const box = $("dashboard-error");
    box.textContent = "Could not read the fleet: check the ops token.";
    box.hidden = false;
    opened = false;
  }
}
$("dashboard-open").addEventListener("click", load);
$("dashboard-refresh").addEventListener("click", load);
$("exposures-ecosystem").addEventListener("change", () => { if (opened) load(); });
</script></body></html>"""



def parse_as_of(ctx):
    raw = query_one(ctx, "as_of")
    if raw is None:
        return None
    if not re.fullmatch(r"[0-9]+", raw):
        err(422, "validation_failed", "as_of")
    value = int(raw)
    if value > STATE.highest_day or value < STATE.import_floor:
        err(422, "validation_failed", "as_of")
    return value


def view_as_of(as_of, known=None):
    if as_of is None:
        return DERIVED, STATE.highest_day
    events = STATE.events
    if known is not None:
        prefix = []
        for ev in events:
            if ev["day"] > known:
                break
            prefix.append(ev)
        events = prefix
    events = [ev for ev in events if ev["day"] <= as_of]
    return STATE.derive(events), as_of


def parse_known(ctx, as_of):
    raw = query_one(ctx, "known")
    if raw is None:
        return None
    if as_of is None or not re.fullmatch(r"[0-9]+", raw):
        err(422, "validation_failed", "known")
    value = int(raw)
    if value < as_of or value > STATE.highest_day or value < STATE.import_floor:
        err(422, "validation_failed", "known")
    return value


def get_deployment(ctx, deployment_id):
    ctx.authenticate({"team", "ops"})
    check_query(ctx, ["as_of"])
    dep = dep_or_404(ctx, deployment_id)
    as_of = parse_as_of(ctx)
    if as_of is not None:
        view, _ = view_as_of(as_of)
        dep = view["deployments"][deployment_id]
    return 200, {"deployment": public_deployment(dep)}


def get_advisory(ctx, advisory_id):
    ctx.authenticate({"ops"})
    check_query(ctx, [])
    adv = DERIVED["advisories"].get(advisory_id)
    if adv is None:
        err(404, "not_found")
    return 200, {"advisory": public_advisory(adv)}


def get_exposures(ctx):
    ctx.authenticate({"team", "ops"})
    check_query(ctx, ["deployment_id", "limit", "after", "ecosystem", "as_of", "known"])
    dep_filter = query_one(ctx, "deployment_id")
    if dep_filter is not None:
        dep_or_404(ctx, dep_filter)
    limit_raw = query_one(ctx, "limit")
    limit = 100
    if limit_raw is not None:
        if not re.fullmatch(r"[0-9]+", limit_raw) or not (1 <= int(limit_raw) <= 500):
            err(422, "validation_failed", "limit")
        limit = int(limit_raw)
    after_raw = query_one(ctx, "after")
    after = None
    if after_raw is not None:
        parts = after_raw.split("/")
        if len(parts) != 2 or not valid_id(parts[0]) or not valid_id(parts[1]):
            err(422, "validation_failed", "after")
        after = (parts[0], parts[1])
    eco_filter = query_one(ctx, "ecosystem")
    if eco_filter is not None and not valid_ecosystem(eco_filter):
        err(422, "validation_failed", "ecosystem")
    as_of = parse_as_of(ctx)
    known = parse_known(ctx, as_of)
    view, day_read = view_as_of(as_of, known)
    rows = open_exposures(view, day_read)
    if eco_filter is not None:
        rows = [r for r in rows if r["ecosystem"] == eco_filter]
    if ctx.team_id() is not None:
        rows = [r for r in rows if r["_dep"]["team_id"] == ctx.team_id()]
    if dep_filter is not None:
        rows = [r for r in rows if r["deployment_id"] == dep_filter]
    if after is not None:
        rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > after]
    page = rows[:limit]
    return 200, {"exposures": [public_exposure(r) for r in page],
                 "has_more": len(rows) > limit}


def get_summary(ctx):
    ctx.authenticate({"ops"})
    check_query(ctx, ["as_of", "known"])
    as_of = parse_as_of(ctx)
    known = parse_known(ctx, as_of)
    view, day_read = view_as_of(as_of, known)
    rows = open_exposures(view, day_read)
    return 200, {
        "day": day_read,
        "open_exposures": len(rows),
        "overdue": sum(1 for r in rows if r["overdue"]),
        "exploited_open": sum(1 for r in rows if r["exploited"]),
        "risk": sum(weight(r, day_read) for r in rows),
    }


def handle(method, ctx):
    path = ctx.path
    if method == "GET" and path == "/health":
        return 200, {"status": "ok"}
    if method == "GET" and path == "/dashboard":
        return 200, ("__html__", DASHBOARD_HTML)
    if method == "POST" and path == "/_test/reset":
        body = validate_reset(ctx.parse_body())
        apply_record({"type": "reset", "base": body, "events": [], "idem": [],
                      "highest_day": 0, "seq": 0})
        # truncate the log to just this reset so restart replays cleanly
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(LOG_PATH, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "reset", "base": body, "events": [],
                                "idem": [], "highest_day": 0, "seq": 0}) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return 204, None
    if method == "GET" and path == "/_test/export":
        if STATE.reset_base is None:
            err(422, "validation_failed", "no state")
        return 200, export_document()
    if method == "POST" and path == "/_test/import":
        doc = validate_import(ctx.parse_body())
        floor = doc["highest_day"] if doc.get("stage", STAGE) < STAGE else doc.get("import_floor", 0)
        rec = {"type": "import", "base": doc["base"], "events": doc["events"],
               "idem": doc["idem"], "highest_day": doc["highest_day"], "seq": doc["seq"],
               "import_floor": floor}
        apply_record(rec, persist_it=False)
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(LOG_PATH, "w", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
            f.flush()
            os.fsync(f.fileno())
        rebuild()
        return 204, None
    if DERIVED is None:
        err(404, "not_found")
    if method == "POST":
        fn = MUTATING.get((method, path))
        if fn is not None:
            return run_mutating(ctx, lambda: fn(ctx, None))
        for pattern, fn in MUTATING_PATTERNS:
            m = pattern.match(path)
            if m:
                return run_mutating(ctx, lambda fn=fn, m=m: fn(ctx, m))
    if method == "GET":
        if path == "/exposures":
            return get_exposures(ctx)
        if path == "/summary":
            return get_summary(ctx)
        m = re.match(r"^/deployments/([^/]+)$", path)
        if m:
            return get_deployment(ctx, m.group(1))
        m = re.match(r"^/advisories/([^/]+)$", path)
        if m:
            return get_advisory(ctx, m.group(1))
    err(404, "not_found")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _dispatch(self, method):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        query = {}
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            query.setdefault(k, []).append(v)
        ctx = Ctx(self, parsed.path, query, raw)
        with LOCK:
            try:
                status, payload = handle(method, ctx)
            except ApiError as e:
                status = e.status
                payload = {"error": {"code": e.code, "message": e.message}}
            except Exception as e:  # never leak a stack to the wire
                status = 500
                payload = {"error": {"code": "internal", "message": str(e)}}
        if isinstance(payload, tuple) and payload and payload[0] == "__html__":
            body = payload[1].encode()
            content_type = "text/html; charset=utf-8"
        else:
            body = b"" if payload is None else json.dumps(payload).encode()
            content_type = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_PATCH(self):
        self._dispatch("PATCH")


def main():
    load()
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
