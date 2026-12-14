#!/usr/bin/env python3
"""Stage-4 checks: amendments, withdrawal, since, late scans, known, acceptances."""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error
PORT = 18091; BASE = f"http://127.0.0.1:{PORT}"; fails = []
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
             "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0,1,2,3,4,5,6]}],
             "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
    call("POST", "/_test/reset", reset)
    k = [0]
    def K(): k[0] += 1; return f"k{k[0]}"
    for v in ["1.0.0", "1.5.0", "2.0.0"]:
        call("POST", "/releases", {"package": "libz", "version": v, "day": 0}, "feed", K())
    call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
         "ranges": [{"introduced": None, "fixed": "1.5.0"}], "severity": 50, "likelihood": 5, "day": 2}, "feed", K())
    call("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan", K())
    s, b = call("GET", "/exposures", token="ops")
    check("opened 3 fix+90 sev50", b["exposures"][0]["opened_day"] == 3 and b["exposures"][0]["fix_by"] == 93
          and b["exposures"][0]["accepted_until"] is None, b)
    # amendment severity 95: fix_by becomes opened+7
    s, b = call("POST", "/advisories/A1/amendments", {"day": 10, "severity": 95}, "feed", K())
    check("amend severity", s == 200 and b["advisory"]["severity"] == 95 and b["advisory"]["amended_day"] == 10, (s, b))
    s, b = call("GET", "/exposures", token="ops")
    check("fix_by moves with severity", b["exposures"][0]["fix_by"] == 10, b)
    # as_of day 5: severity then 50, fix 93
    s, b = call("GET", "/exposures?as_of=5", token="ops")
    check("as_of old severity", b["exposures"][0]["fix_by"] == 93, b)
    # exploited since before publication
    s, b = call("POST", "/advisories/A1/exploited", {"day": 12, "since": 1}, "feed", K())
    check("since before publication", s == 409 and b["error"]["code"] == "before_publication", (s, b))
    s, b = call("POST", "/advisories/A1/exploited", {"day": 12, "since": 4}, "feed", K())
    check("exploited since", s == 200 and b["advisory"]["exploited_day"] == 4, (s, b))
    # acceptance until 30: weight 0, not overdue
    s, b = call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 13}, "tt", K())
    check("acceptance", s == 201 and b["acceptance"] == {"deployment_id": "d1", "advisory_id": "A1", "from": 13, "until": 30}, (s, b))
    s, b = call("GET", "/summary", token="ops")
    check("accepted weight 0 not overdue", b["risk"] == 0 and b["overdue"] == 0 and b["exploited_open"] == 1, b)
    s, b = call("GET", "/exposures", token="ops")
    check("accepted_until", b["exposures"][0]["accepted_until"] == 30, b)
    # plan day 14 slots 5: accepted exposure need not close -> no upgrade required
    s, b = call("POST", "/plans", {"day": 14, "slots": 5}, "ops", K())
    check("plan skips accepted", b["plan"]["upgrades"] == [], b)
    # late scan day 5 (highest 14, within 14) reporting fixed version from day5:
    # known view: as_of=6 known=13 shows exposure; known=14 includes late scan? late scan accepted after day14 plan, first event day>14 none yet
    s, b = call("POST", "/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]}, "scan", K())
    check("late scan accepted", s == 200 and b["deployment"]["last_scan_day"] == 5, (s, b))
    # current running is scan max day = day5 fixed -> exposure closed now
    s, b = call("GET", "/exposures", token="ops")
    check("late scan closes current", b["exposures"] == [], b)
    # as_of=4 (before late scan day) still exposed; known=13 (before late scan accepted) as_of=6 exposed
    s, b = call("GET", "/exposures?as_of=6&known=13", token="ops")
    check("known before late scan", len(b["exposures"]) == 1, b)
    s, b = call("GET", "/exposures?as_of=6&known=14", token="ops")
    check("known includes late scan", b["exposures"] == [], b)
    s, b = call("GET", "/exposures?known=14", token="ops")
    check("known without as_of 422", s == 422, (s, b))
    # scan too late: highest 14, day -? day0 is 14 lower, allowed; advance highest then too late
    call("POST", "/releases", {"package": "libz", "version": "2.1.0", "day": 30}, "feed", K())
    s, b = call("POST", "/deployments/d1/scans", {"day": 15, "packages": []}, "scan", K())
    check("scan >14 late stale", s == 409 and b["error"]["code"] == "stale_time", (s, b))
    # withdrawal
    call("POST", "/deployments/d1/scans", {"day": 30, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan", K())
    s, b = call("GET", "/exposures", token="ops")
    check("exposed again", len(b["exposures"]) == 1, b)
    s, b = call("POST", "/advisories/A1/withdrawal", {"day": 31}, "feed", K())
    check("withdrawal", s == 200 and b["advisory"]["withdrawn_day"] == 31, (s, b))
    s, b = call("GET", "/exposures", token="ops")
    check("withdrawn exposes nothing", b["exposures"] == [], b)
    s, b = call("POST", "/advisories/A1/amendments", {"day": 32, "severity": 10}, "feed", K())
    check("amend withdrawn 409", s == 409 and b["error"]["code"] == "withdrawn", (s, b))
    s, b = call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 32}, "ops", K())
    check("accept not exposed 409", s == 409 and b["error"]["code"] == "not_exposed", (s, b))
    # import stage3 floor: scan before floor stale, known below floor 422
    doc = {"format": "exposure-export", "stage": 3, "base": reset, "events": [], "idem": [],
           "highest_day": 20, "seq": 0}
    s, b = call("POST", "/_test/import", doc)
    check("import stage3", s == 204, (s, b))
    s, b = call("POST", "/deployments/d1/scans", {"day": 19, "packages": []}, "scan", K())
    check("scan before import floor stale", s == 409, (s, b))
    s, b = call("GET", "/summary?as_of=20&known=19", token="ops")
    check("known below floor 422", s == 422, (s, b))
finally:
    proc.terminate()
print("FAILURES:", fails if fails else "none"); sys.exit(1 if fails else 0)
