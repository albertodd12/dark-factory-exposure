#!/usr/bin/env python3
"""Stage-3 checks: requires, via, as_of, planner companion sets."""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error
PORT = 18087; BASE = f"http://127.0.0.1:{PORT}"; fails = []
def call(m, p, body=None, token=None, key=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(BASE + p, data=data, method=m)
    if token: r.add_header("Authorization", "Bearer " + token)
    if key: r.add_header("Idempotency-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=5) as x:
            b = x.read(); return x.status, (json.loads(b) if b else None)
    except urllib.error.HTTPError as e:
        b = e.read(); return e.code, (json.loads(b) if b else None)
def check(n, c, x=""):
    print(("PASS " if c else "FAIL ") + n, "" if c else x)
    if not c: fails.append(n)
env = dict(os.environ, PORT=str(PORT), DATA_DIR=tempfile.mkdtemp())
proc = subprocess.Popen([sys.executable, "app.py"], env=env, cwd=os.path.dirname(os.path.abspath(__file__)))
try:
    for _ in range(50):
        try: call("GET", "/health"); break
        except Exception: time.sleep(.1)
    reset = {"teams": [{"team_id": "t1", "token": "tt"}],
             "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}],
             "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
    call("POST", "/_test/reset", reset)
    k = [0]
    def K(): k[0] += 1; return f"k{k[0]}"
    def rel(pkg, ver, day=0, requires=None):
        body = {"ecosystem": "wren", "package": pkg, "version": ver, "day": day}
        if requires: body["requires"] = requires
        return call("POST", "/releases", body, "feed", K())
    # spec example: libz/api/worker 1.0.0, clients require libz <1.1.0
    rel("libz", "1.0.0"); rel("libz", "1.1.0"); rel("libz", "2.0.0")
    rel("api", "1.0.0", requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
    rel("api", "2.0.0", requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])
    rel("worker", "1.0.0", requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
    rel("worker", "2.0.0", requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])
    s, b = rel("api", "3.0.0", requires=[{"package": "api", "range": {"introduced": None, "fixed": None}}])
    check("requires own pkg 422", s == 422, (s, b))
    s, b = call("POST", "/releases", {"ecosystem": "wren", "package": "solo", "version": "1.0.0", "day": 0}, "feed", K())
    check("release record requires []", b["release"]["requires"] == [], b)
    call("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
         "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 90, "likelihood": 5, "day": 1}, "feed", K())
    call("POST", "/deployments/d1/scans", {"day": 2, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "worker", "version": "1.0.0"}]}, "scan", K())
    s, b = call("GET", "/exposures", token="ops")
    check("via top-level", len(b["exposures"]) == 1 and b["exposures"][0]["via"] == ["api", "worker"], b)
    # plan day 7 slots 3 must move api+worker+libz(1.1.0) together
    s, b = call("POST", "/plans", {"day": 7, "slots": 3}, "ops", K())
    ups = {(u["package"], u["version"]) for u in b["plan"]["upgrades"]}
    check("companion set closes", ups == {("api", "2.0.0"), ("worker", "2.0.0"), ("libz", "1.1.0")}, b)
    # as_of: day 1 advisory published but no scan yet -> no exposures; day 2 one
    s, b = call("GET", "/exposures?as_of=1", token="ops")
    check("as_of before scan", b["exposures"] == [], b)
    s, b = call("GET", "/summary?as_of=2", token="ops")
    check("summary as_of", b["day"] == 2 and b["open_exposures"] == 1, b)
    s, b = call("GET", "/deployments/d1?as_of=1", token="ops")
    check("deployment as_of no scan", b["deployment"]["packages"] == [] and b["deployment"]["last_scan_day"] is None, b)
    s, b = call("GET", "/summary?as_of=99", token="ops")
    check("as_of future 422", s == 422, (s, b))
    # import stage-2 doc: as_of floor = its highest_day
    doc = {"format": "exposure-export", "stage": 2, "base": reset, "events": [], "idem": [],
           "highest_day": 5, "seq": 0}
    s, b = call("POST", "/_test/import", doc)
    check("import stage2", s == 204, (s, b))
    s, b = call("GET", "/summary?as_of=3", token="ops")
    check("as_of below import floor 422", s == 422, (s, b))
    s, b = call("GET", "/summary?as_of=5", token="ops")
    check("as_of at floor ok", s == 200, (s, b))
finally:
    proc.terminate()
print("FAILURES:", fails if fails else "none"); sys.exit(1 if fails else 0)
