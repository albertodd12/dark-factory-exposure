#!/usr/bin/env python3
"""Exposure service, stage 1. Python standard library only.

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

STAGE = 1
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


def parse_version(text):
    """plain version -> tuple, or None if invalid."""
    if not isinstance(text, str) or len(text) > 64:
        return None
    parts = text.split(".")
    if len(parts) != 3:
        return None
    out = []
    for p in parts:
        if not NUM_RE.match(p):
            return None
        out.append(int(p))
    return tuple(out)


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


def check_range(r):
    if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
        err(422, "validation_failed", "range")
    lo, hi = r["introduced"], r["fixed"]
    for v in (lo, hi):
        if v is not None and parse_version(v) is None:
            err(422, "validation_failed", "range bound")
    if lo is not None and hi is not None and not parse_version(lo) < parse_version(hi):
        err(422, "validation_failed", "range order")
    return {"introduced": lo, "fixed": hi}


def check_ranges(v):
    if not isinstance(v, list) or not (1 <= len(v) <= 10):
        err(422, "validation_failed", "ranges")
    return [check_range(r) for r in v]


def in_range(version_tuple, r):
    lo, hi = r["introduced"], r["fixed"]
    if lo is not None and version_tuple < parse_version(lo):
        return False
    if hi is not None and not version_tuple < parse_version(hi):
        return False
    return True


def in_any_range(version_tuple, ranges):
    return any(in_range(version_tuple, r) for r in ranges)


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

    # derived indexes, rebuilt from base + events
    def derive(self):
        base = self.reset_base
        teams = [t["team_id"] for t in base["teams"]]
        deployments = {}
        for d in base["deployments"]:
            deployments[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": {}, "last_scan_day": None, "scans": [], "changes": [],
            }
        tokens = {}          # token -> caller identity string
        token_history = set()
        for t in base["teams"]:
            tokens[t["token"]] = "team:" + t["team_id"]
            token_history.add(t["token"])
        for role in ("feed", "scanner", "ops"):
            tokens[base[role + "_token"]] = role
            token_history.add(base[role + "_token"])
        releases = {}        # (package, version_tuple) -> record
        releases_by_pkg = {} # package -> [record]
        advisories = {}      # id -> record
        plans = {}           # day -> plan record
        for ev in self.events:
            kind = ev["kind"]
            if kind == "release":
                rec = {"package": ev["package"], "version": ev["version"], "day": ev["day"]}
                releases[(ev["package"], parse_version(ev["version"]))] = rec
                releases_by_pkg.setdefault(ev["package"], []).append(rec)
            elif kind == "advisory":
                advisories[ev["advisory_id"]] = {
                    "advisory_id": ev["advisory_id"], "package": ev["package"],
                    "ranges": ev["ranges"], "severity": ev["severity"],
                    "likelihood": ev["likelihood"], "published_day": ev["day"],
                    "exploited_day": None, "seq": ev.get("seq", 0),
                }
            elif kind == "exploited":
                advisories[ev["advisory_id"]]["exploited_day"] = ev["day"]
            elif kind == "scan":
                dep = deployments[ev["deployment_id"]]
                dep["scans"].append(ev)
                dep["packages"] = {p["package"]: p["version"] for p in ev["packages"]}
                dep["last_scan_day"] = ev["day"]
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
        for lst in releases_by_pkg.values():
            lst.sort(key=lambda r: parse_version(r["version"]))
        return {
            "teams": teams, "deployments": deployments, "tokens": tokens,
            "token_history": token_history, "releases": releases,
            "releases_by_pkg": releases_by_pkg, "advisories": advisories,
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
    """Day the currently-open exposure opened, from scan/advisory timeline."""
    moments = []
    for ev in dep["scans"]:
        moments.append((ev["day"], ev["seq"], "scan", ev))
    moments.append((adv["published_day"], adv.get("seq", 0), "advisory", adv))
    moments.sort(key=lambda m: (m[0], m[1]))
    running = {}
    published = False
    opened = None
    holding = False
    for day, seq, kind, ev in moments:
        if kind == "scan":
            running = {p["package"]: p["version"] for p in ev["packages"]}
        else:
            published = True
        now = False
        if published and adv["package"] in running:
            now = in_any_range(parse_version(running[adv["package"]]), adv["ranges"])
        if now and not holding:
            opened = day
        holding = now
    return opened


def open_exposures(view, day_read):
    """All open exposures in (deployment_id, advisory_id) order."""
    adv_by_pkg = {}
    for adv in view["advisories"].values():
        adv_by_pkg.setdefault(adv["package"], []).append(adv)
    out = []
    for dep_id in sorted(view["deployments"]):
        dep = view["deployments"][dep_id]
        rows = []
        for pkg, version in dep["packages"].items():
            vt = parse_version(version)
            for adv in adv_by_pkg.get(pkg, []):
                if in_any_range(vt, adv["ranges"]):
                    opened = exposure_opened_day(dep, adv)
                    fix_by = opened + fixby_days(adv["severity"])
                    rows.append({
                        "deployment_id": dep_id, "advisory_id": adv["advisory_id"],
                        "package": pkg, "version": version, "opened_day": opened,
                        "fix_by": fix_by,
                        "exploited": adv["exploited_day"] is not None,
                        "overdue": day_read > fix_by,
                        "_adv": adv, "_dep": dep,
                    })
        rows.sort(key=lambda r: r["advisory_id"])
        out.extend(rows)
    return out


def public_exposure(row):
    return {k: row[k] for k in ("deployment_id", "advisory_id", "package", "version",
                                 "opened_day", "fix_by", "exploited", "overdue")}


def weight(row, day):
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
        "packages": [{"package": p, "version": dep["packages"][p]}
                     for p in sorted(dep["packages"])],
        "last_scan_day": dep["last_scan_day"],
    }


def public_advisory(adv):
    return {
        "advisory_id": adv["advisory_id"], "package": adv["package"],
        "ranges": adv["ranges"], "severity": adv["severity"],
        "likelihood": adv["likelihood"], "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }


# ---------------------------------------------------------------- planner

def plan_upgrades(view, day, slots):
    """Greedy planner: repeatedly add the feasible upgrade with the best
    net risk closed per slot, weighted by how long the exposure would
    otherwise stay open (days until the deployment's next window).
    Continues while any feasible upgrade closes an open exposure and a
    slot remains (rule 4)."""
    exposures = open_exposures(view, day)
    by_dep_pkg = {}
    for row in exposures:
        by_dep_pkg.setdefault((row["deployment_id"], row["package"]), []).append(row)
    adv_by_pkg = {}
    for adv in view["advisories"].values():
        adv_by_pkg.setdefault(adv["package"], []).append(adv)

    def next_window_gap(dep):
        for gap in range(1, 8):
            if (day + gap) % 7 in dep["windows"]:
                return gap
        return 7

    chosen = {}   # (dep_id, package) -> version text
    remaining = slots
    while remaining > 0:
        best = None  # (score, dep_id, package, version)
        for (dep_id, pkg), rows in by_dep_pkg.items():
            if (dep_id, pkg) in chosen:
                continue
            dep = view["deployments"][dep_id]
            if day % 7 not in dep["windows"]:
                continue
            current = parse_version(dep["packages"][pkg])
            gap = next_window_gap(dep)
            for rel in view["releases_by_pkg"].get(pkg, []):
                vt = parse_version(rel["version"])
                if vt <= current:
                    continue
                closed = [r for r in rows if not in_any_range(vt, r["_adv"]["ranges"])]
                if not closed:
                    continue
                benefit = sum(weight(r, day) for r in closed)
                # exposures the upgrade would newly open count against it
                for adv in adv_by_pkg.get(pkg, []):
                    if in_any_range(vt, adv["ranges"]) and not in_any_range(current, adv["ranges"]):
                        benefit -= dep["criticality"] * adv["severity"] * (
                            10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1)
                # closing now saves `gap` days of weight; overdue pressure
                # before the next window adds urgency
                score = benefit * gap
                for r in closed:
                    if day <= r["fix_by"] < day + gap:
                        score += weight(r, day) * 2
                # tiny preference for newer versions on ties
                score = score * 1000 + min(vt[0] * 100 + vt[1], 999)
                cand = (score, dep_id, pkg, rel["version"])
                if best is None or cand[0] > best[0]:
                    best = cand
        if best is None:
            break
        _, dep_id, pkg, version = best
        chosen[(dep_id, pkg)] = version
        remaining -= 1
    return [{"deployment_id": d, "package": p, "version": v}
            for (d, p), v in sorted(chosen.items())]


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
    }


def validate_import(body):
    if not isinstance(body, dict) or body.get("format") != "exposure-export":
        err(422, "validation_failed", "not an export document")
    if body.get("stage") != STAGE:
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
    check_fields(body, ["package", "version", "day"])
    if not valid_package(body["package"]) or parse_version(body["version"]) is None:
        err(422, "validation_failed", "package/version")
    day = check_day(body)
    return body, day, lambda: do_release(body, day)


def do_release(body, day):
    stale_check(day)
    key = (body["package"], parse_version(body["version"]))
    if key in DERIVED["releases"]:
        err(409, "already_released")
    ev = {"kind": "release", "package": body["package"], "version": body["version"],
          "day": day, "seq": next_seq()}
    return 201, {"release": {"package": body["package"], "version": body["version"], "day": day}}, ev


def h_advisory(ctx):
    ctx.authenticate({"feed"})
    body = ctx.parse_body()
    check_fields(body, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"])
    if not valid_id(body["advisory_id"]) or not valid_package(body["package"]):
        err(422, "validation_failed", "id/package")
    ranges = check_ranges(body["ranges"])
    if not is_int(body["severity"]) or not (0 <= body["severity"] <= 100):
        err(422, "validation_failed", "severity")
    if not is_int(body["likelihood"]) or not (0 <= body["likelihood"] <= 1000):
        err(422, "validation_failed", "likelihood")
    day = check_day(body)
    clean = dict(body, ranges=ranges)
    return clean, day, lambda: do_advisory(clean, day)


def do_advisory(body, day):
    stale_check(day)
    if body["advisory_id"] in DERIVED["advisories"]:
        err(409, "already_exists")
    ev = {"kind": "advisory", "advisory_id": body["advisory_id"], "package": body["package"],
          "ranges": body["ranges"], "severity": body["severity"],
          "likelihood": body["likelihood"], "day": day, "seq": next_seq()}
    adv = {"advisory_id": body["advisory_id"], "package": body["package"],
           "ranges": body["ranges"], "severity": body["severity"],
           "likelihood": body["likelihood"], "published_day": day, "exploited_day": None}
    return 201, {"advisory": adv}, ev


def h_exploited(ctx, advisory_id):
    ctx.authenticate({"feed"})
    if advisory_id not in DERIVED["advisories"]:
        err(404, "not_found")
    body = ctx.parse_body()
    check_fields(body, ["day"])
    day = check_day(body)
    return body, day, lambda: do_exploited(advisory_id, day)


def do_exploited(advisory_id, day):
    stale_check(day)
    adv = DERIVED["advisories"][advisory_id]
    if adv["exploited_day"] is not None:
        err(409, "already_exploited")
    ev = {"kind": "exploited", "advisory_id": advisory_id, "day": day, "seq": next_seq()}
    out = public_advisory(adv)
    out["exploited_day"] = day
    return 200, {"advisory": out}, ev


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
        check_fields(p, ["package", "version"])
        if not valid_package(p["package"]) or parse_version(p["version"]) is None:
            err(422, "validation_failed", "package/version")
        if p["package"] in seen:
            err(422, "validation_failed", "duplicate package")
        seen.add(p["package"])
    return body, day, lambda: do_scan(deployment_id, body, day)


def do_scan(deployment_id, body, day):
    stale_check(day)
    for p in body["packages"]:
        if (p["package"], parse_version(p["version"])) not in DERIVED["releases"]:
            err(409, "unknown_release")
    ev = {"kind": "scan", "deployment_id": deployment_id, "day": day,
          "packages": body["packages"], "seq": next_seq()}
    dep = dict(DERIVED["deployments"][deployment_id])
    dep = {**dep, "packages": {p["package"]: p["version"] for p in body["packages"]},
           "last_scan_day": day}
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


MUTATING = {
    ("POST", "/releases"): lambda ctx, m: h_release(ctx),
    ("POST", "/advisories"): lambda ctx, m: h_advisory(ctx),
    ("POST", "/tokens"): lambda ctx, m: h_token(ctx),
    ("POST", "/plans"): lambda ctx, m: h_plan(ctx),
}
MUTATING_PATTERNS = [
    (re.compile(r"^/advisories/([^/]+)/exploited$"), lambda ctx, m: h_exploited(ctx, m.group(1))),
    (re.compile(r"^/deployments/([^/]+)/scans$"), lambda ctx, m: h_scan(ctx, m.group(1))),
    (re.compile(r"^/deployments/([^/]+)/changes$"), lambda ctx, m: h_change(ctx, m.group(1))),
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


def get_deployment(ctx, deployment_id):
    ctx.authenticate({"team", "ops"})
    check_query(ctx, [])
    dep = dep_or_404(ctx, deployment_id)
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
    check_query(ctx, ["deployment_id", "limit", "after"])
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
    rows = open_exposures(DERIVED, STATE.highest_day)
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
    check_query(ctx, [])
    rows = open_exposures(DERIVED, STATE.highest_day)
    return 200, {
        "day": STATE.highest_day,
        "open_exposures": len(rows),
        "overdue": sum(1 for r in rows if r["overdue"]),
        "exploited_open": sum(1 for r in rows if r["exploited"]),
        "risk": sum(weight(r, STATE.highest_day) for r in rows),
    }


def handle(method, ctx):
    path = ctx.path
    if method == "GET" and path == "/health":
        return 200, {"status": "ok"}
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
        rec = {"type": "import", "base": doc["base"], "events": doc["events"],
               "idem": doc["idem"], "highest_day": doc["highest_day"], "seq": doc["seq"]}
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
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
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
