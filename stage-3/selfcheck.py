#!/usr/bin/env python3
"""Builder self-check for stage 1, written from the spec."""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

PORT = 18085
BASE = f"http://127.0.0.1:{PORT}"
fails = []

def call(method, path, body=None, token=None, key=None, raw=False):
    data = None if body is None else (body if raw else json.dumps(body).encode())
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token: req.add_header("Authorization", "Bearer " + token)
    if key: req.add_header("Idempotency-Key", key)
    if data: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            b = r.read()
            return r.status, (json.loads(b) if b else None)
    except urllib.error.HTTPError as e:
        b = e.read()
        return e.code, (json.loads(b) if b else None)

def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra if not cond else "")
    if not cond: fails.append(name)

def main():
    data = tempfile.mkdtemp()
    env = dict(os.environ, PORT=str(PORT), DATA_DIR=data)
    proc = subprocess.Popen([sys.executable, "app.py"], env=env,
                            cwd=os.path.dirname(os.path.abspath(__file__)))
    try:
        for _ in range(50):
            try:
                s, _ = call("GET", "/health"); break
            except Exception: time.sleep(0.1)
        check("health", s == 200)
        reset = {"teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
                 "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                                 {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1]}],
                 "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
        s, _ = call("POST", "/_test/reset", reset); check("reset 204", s == 204, s)
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", "k1")
        check("release", s == 201, (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", "k1")
        check("release idempotent repeat", s == 201, (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", "k2")
        check("release duplicate 409", s == 409 and b["error"]["code"] == "already_released", (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0}, "feed", "k1")
        check("key reuse 409", s == 409 and b["error"]["code"] == "idempotency_key_reuse", (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "01.2.0", "day": 0}, "feed", "k3")
        check("bad version 422", s == 422, (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0, "x": 1}, "feed", "k4")
        check("unknown field 422", s == 422, (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0}, "ops", "k5")
        check("forbidden 403", s == 403, (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0}, None, "k6")
        check("unauth 401", s == 401, (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0}, "feed")
        check("missing key 422", s == 422, (s, b))
        call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 1}, "feed", "k7")
        s, b = call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                     "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                     "severity": 75, "likelihood": 120, "day": 3}, "feed", "k8")
        check("advisory", s == 201 and b["advisory"]["published_day"] == 3, (s, b))
        s, b = call("POST", "/deployments/d1/scans",
                    {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan", "k9")
        check("scan", s == 200 and b["deployment"]["last_scan_day"] == 4, (s, b))
        s, b = call("GET", "/exposures", token="ops")
        check("exposure open fix_by 34", s == 200 and len(b["exposures"]) == 1
              and b["exposures"][0]["opened_day"] == 4 and b["exposures"][0]["fix_by"] == 34, (s, b))
        s, b = call("GET", "/exposures", token="tok-t2")
        check("team isolation", s == 200 and b["exposures"] == [], (s, b))
        s, b = call("GET", "/deployments/d1", token="tok-t2")
        check("other team dep 404", s == 404, (s, b))
        s, b = call("GET", "/summary", token="ops")
        check("summary", b == {"day": 4, "open_exposures": 1, "overdue": 0,
                               "exploited_open": 0, "risk": 225}, b)
        # day 7 is window 0 for d1 (7 mod 7 = 0)
        s, b = call("POST", "/plans", {"day": 7, "slots": 12}, "ops", "k10")
        check("plan upgrades d1 libz 1.2.0", s == 201 and b["plan"]["upgrades"] ==
              [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}], (s, b))
        s, b = call("POST", "/plans", {"day": 7, "slots": 1}, "ops", "k11")
        check("already planned", s == 409 and b["error"]["code"] == "already_planned", (s, b))
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.3.0", "day": 5}, "feed", "k12")
        check("stale 409", s == 409 and b["error"]["code"] == "stale_time", (s, b))
        s, b = call("POST", "/advisories/A1/exploited", {"day": 9}, "feed", "k13")
        check("exploited", s == 200 and b["advisory"]["exploited_day"] == 9, (s, b))
        s, b = call("GET", "/summary", token="ops")
        check("summary exploited risk x10", b["risk"] == 2250 and b["exploited_open"] == 1, b)
        s, b = call("POST", "/tokens", {"team_id": "t1", "token": "tok-t1-new", "day": 10}, "ops", "k14")
        check("token rotate", s == 200, (s, b))
        s, b = call("GET", "/deployments/d1", token="tok-t1")
        check("old token dead", s == 401, (s, b))
        s, b = call("GET", "/deployments/d1", token="tok-t1-new")
        check("new token works", s == 200, (s, b))
        s, b = call("POST", "/tokens", {"team_id": "t1", "token": "tok-t1", "day": 10}, "ops", "k15")
        check("token taken history", s == 409 and b["error"]["code"] == "token_taken", (s, b))
        # export / import round trip
        s, doc = call("GET", "/_test/export")
        check("export", s == 200, s)
        call("POST", "/_test/reset", reset)
        s, b = call("GET", "/summary", token="ops")
        check("after reset empty", b["open_exposures"] == 0, b)
        s, _ = call("POST", "/_test/import", doc)
        check("import 204", s == 204, s)
        s, b = call("GET", "/summary", token="ops")
        check("import restored", b["open_exposures"] == 1 and b["day"] == 10, b)
        s, b = call("POST", "/_test/import", {"format": "nope"})
        check("import invalid 422", s == 422, (s, b))
        # pagination
        s, b = call("GET", "/exposures?limit=0", token="ops")
        check("limit 422", s == 422, (s, b))
        s, b = call("GET", "/exposures?after=d1/A1", token="ops")
        check("after page empty", s == 200 and b["exposures"] == [] and not b["has_more"], (s, b))
        # restart persistence
        proc.terminate(); proc.wait(timeout=5)
        proc = subprocess.Popen([sys.executable, "app.py"], env=env,
                                cwd=os.path.dirname(os.path.abspath(__file__)))
        for _ in range(50):
            try:
                s, _ = call("GET", "/health"); break
            except Exception: time.sleep(0.1)
        s, b = call("GET", "/summary", token="ops")
        check("restart persistence", b["open_exposures"] == 1 and b["day"] == 10, b)
        s, b = call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", "k1")
        check("idempotent after restart", s == 201, (s, b))
    finally:
        proc.terminate()
    print("FAILURES:", fails if fails else "none")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
