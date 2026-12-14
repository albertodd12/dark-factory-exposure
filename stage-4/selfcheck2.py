#!/usr/bin/env python3
"""Stage-2 checks: version orders, shared slots, yank, freeze, dashboard."""
import importlib.util, json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error
spec = importlib.util.spec_from_file_location("app", os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py"))
app = importlib.util.module_from_spec(spec); spec.loader.exec_module(app)
fails = []
def check(n, c, x=""):
    print(("PASS " if c else "FAIL ") + n, "" if c else x)
    if not c: fails.append(n)
def lt(eco, a, b): return app.vcmp(eco, a, b) < 0
def eq(eco, a, b): return app.vcmp(eco, a, b) == 0
# wren
check("wren prerelease older", lt("wren", "1.4.0-rc.2", "1.4.0"))
check("wren numeric newer than alpha", lt("wren", "1.0.0-alpha", "1.0.0-1"))
check("wren alpha string", lt("wren", "1.0.0-alpha", "1.0.0-beta"))
check("wren shorter prerelease older", lt("wren", "1.0.0-rc", "1.0.0-rc.1"))
check("wren build ignored eq", eq("wren", "1.4.0+exp.7", "1.4.0"))
check("wren bad", app.parse_version("1.4", "wren") is None and app.parse_version("1.4.0-01", "wren") is None)
# heron
check("heron epoch", lt("heron", "2.0", "1!0.3"))
check("heron suffix order", lt("heron", "3.1.dev0", "3.1a1") and lt("heron", "3.1a1", "3.1b1")
      and lt("heron", "3.1b1", "3.1rc1") and lt("heron", "3.1rc1", "3.1") and lt("heron", "3.1", "3.1.post3"))
check("heron eq trailing zero", eq("heron", "2.0", "2.0.0"))
check("heron bad", app.parse_version("2.0x1", "heron") is None and app.parse_version("2.0.0.0.0.0.0", "heron") is None)
# crane
check("crane epoch", lt("crane", "1.2", "2:0.9~rc1-1"))
check("crane tilde older", lt("crane", "1.0~rc1", "1.0"))
check("crane revision", lt("crane", "1.2", "1.2-3") and eq("crane", "1.2", "1.2-0"))
check("crane digit numeric", lt("crane", "1.9", "1.10"))
check("crane letter dot plus", lt("crane", "1.0a", "1.0.") and lt("crane", "1.0.", "1.0+"))
check("crane leading zeros eq", eq("crane", "1.02", "1.2"))
check("crane bad", app.parse_version("a1.2", "crane") is None and app.parse_version("1.2-", "crane") is None)

PORT = 18089; BASE = f"http://127.0.0.1:{PORT}"
def call(m, p, body=None, token=None, key=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(BASE + p, data=data, method=m)
    if token: r.add_header("Authorization", "Bearer " + token)
    if key: r.add_header("Idempotency-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=5) as x:
            b = x.read()
            return x.status, (json.loads(b) if b and b[:1] == b"{" else b.decode(errors="replace"))
    except urllib.error.HTTPError as e:
        b = e.read(); return e.code, (json.loads(b) if b else None)

env = dict(os.environ, PORT=str(PORT), DATA_DIR=tempfile.mkdtemp())
proc = subprocess.Popen([sys.executable, "app.py"], env=env, cwd=os.path.dirname(os.path.abspath(__file__)))
try:
    for _ in range(50):
        try: call("GET", "/health"); break
        except Exception: time.sleep(.1)
    reset = {"teams": [{"team_id": "t1", "token": "tt"}],
             "deployments": [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3, "windows": [0]} for i in (1, 2, 3)],
             "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
    call("POST", "/_test/reset", reset)
    k = [0]
    def K(): k[0] += 1; return f"k{k[0]}"
    for v in ["1.9", "2.0", "2.1"]:
        s, b = call("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": v, "day": 0}, "feed", K())
    check("heron release eco", s == 201 and b["release"]["ecosystem"] == "heron", (s, b))
    s, b = call("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}, "feed", K())
    check("same version dup", s == 409, (s, b))
    call("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
         "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 80, "likelihood": 5, "day": 1}, "feed", K())
    for i in (1, 2, 3):
        call("POST", f"/deployments/d{i}/scans", {"day": 2, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.9"}]}, "scan", K())
    s, b = call("GET", "/exposures?ecosystem=heron", token="ops")
    check("eco filter", len(b["exposures"]) == 3 and b["exposures"][0]["ecosystem"] == "heron", b)
    s, b = call("GET", "/exposures?ecosystem=nope", token="ops")
    check("eco filter bad 422", s == 422, (s, b))
    # freeze d3 for day 7, plan day 7 slots 1: d1+d2 share one slot, d3 frozen
    s, b = call("POST", "/freezes", {"deployment_id": "d3", "from": 7, "until": 7, "day": 3}, "tt", K())
    check("freeze own", s == 201, (s, b))
    s, b = call("POST", "/plans", {"day": 7, "slots": 1}, "ops", K())
    ups = b["plan"]["upgrades"]
    check("shared slot 2 deps, frozen excluded", len(ups) == 2 and {u["deployment_id"] for u in ups} == {"d1", "d2"}, b)
    # yank 2.1 then plan day 14 slots 5: d3 still exposed, upgrade to 2.0 not yanked 2.1... 2.0 also closes
    s, b = call("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 8}, "feed", K())
    check("yank same-version name", s == 200 and b["yank"]["version"] == "2.1", (s, b))
    s, b = call("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 8}, "feed", K())
    check("already yanked", s == 409 and b["error"]["code"] == "already_yanked", (s, b))
    s, b = call("POST", "/plans", {"day": 14, "slots": 5}, "ops", K())
    check("plan after yank avoids 2.1", all(u["version"] != "2.1" for u in b["plan"]["upgrades"]) and len(b["plan"]["upgrades"]) == 3, b)
    s, html = call("GET", "/dashboard")
    check("dashboard testids", s == 200 and all(t in html for t in
          ["dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
           "summary-day", "summary-risk", "exposures-ecosystem", 'data-testid="exposures"']), s)
    # import stage-1 shaped document
    doc = {"format": "exposure-export", "stage": 1, "base": reset, "events": [], "idem": [],
           "highest_day": 0, "seq": 0}
    s, b = call("POST", "/_test/import", doc)
    check("import stage1 doc", s == 204, (s, b))
finally:
    proc.terminate()
print("FAILURES:", fails if fails else "none"); sys.exit(1 if fails else 0)
