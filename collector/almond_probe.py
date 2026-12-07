"""One-off check of which extra UniFi data this API key can reach through Site Manager's
connector (read-only GETs and read-only stat POSTs). Writes out/probe-<clientId>.json with,
for each endpoint, the HTTP result and the SHAPE of the reply (keys and types only, no values),
so nothing about anyone's devices is saved."""
import json
import os
import subprocess
import time

API = "https://api.ui.com"


def call(url, key, body=None):
    cfg = 'url = "%s"\nheader = "X-API-KEY: %s"\nheader = "Accept: application/json"\n' % (url, key)
    if body is not None:
        cfg += 'header = "Content-Type: application/json"\nrequest = "POST"\ndata = "%s"\n' % json.dumps(body).replace('"', '\\"')
    p = subprocess.run(["curl", "-sS", "--max-time", "30", "-w", "\n%{http_code}", "-K", "-"],
                       input=cfg.encode(), capture_output=True)
    out, _, code = p.stdout.decode(errors="ignore").rpartition("\n")
    try:
        return code, json.loads(out)
    except ValueError:
        return code, out[:120]


def pick(L):
    for x in L:  # prefer a wireless client / an access point as the example
        if isinstance(x, dict) and (x.get("is_wired") is False or x.get("type") == "uap"):
            return x
    return L[0]


def shape(o, depth=0):
    if depth > 6:
        return "…"
    if isinstance(o, dict):
        return {k: shape(v, depth + 1) for k, v in list(o.items())[:250]}
    if isinstance(o, list):
        return [len(o), shape(pick(o), depth + 1)] if o else [0]
    return type(o).__name__


def probe(key, host_id, site_hint, out_path):
    now = int(time.time())
    res = {"at": now, "results": {}}
    bases = ["%s/v1/connector/consoles/%s/proxy/network" % (API, host_id)]
    base = bases[0]
    # site name used by the classic API
    code, sites = call(base + "/integration/v1/sites", key)
    internal = "default"
    if isinstance(sites, dict):
        for s in sites.get("data") or []:
            internal = s.get("internalReference") or internal
    res["site"] = "ok" if code.startswith("2") else code
    T0, T1 = (now - 7 * 86400) * 1000, now * 1000
    tests = [
        ("threat_v2_log", "/v2/api/site/%s/system-log/threat-alert" % internal, {"timestampFrom": T0, "timestampTo": T1, "pageNumber": 0, "pageSize": 50}),
        ("threat_v2_all", "/v2/api/site/%s/system-log/all" % internal, {"timestampFrom": T0, "timestampTo": T1, "pageNumber": 0, "pageSize": 50}),
        ("security_v2", "/v2/api/site/%s/system-log/security" % internal, {"timestampFrom": T0, "timestampTo": T1, "pageNumber": 0, "pageSize": 50}),
        ("ips_stat_get", "/api/s/%s/stat/ips/event?within=168" % internal, None),
        ("threats_v2", "/v2/api/site/%s/threats?start=%d&end=%d" % (internal, T0, T1), None),
        ("traffic_flows", "/v2/api/site/%s/traffic-flows" % internal, {"timestampFrom": T0, "timestampTo": T1, "pageNumber": 0, "pageSize": 20, "policy_type": ["BLOCKED"]}),
        ("insights_v2", "/v2/api/site/%s/insight/ips" % internal, None),
        ("anomalies", "/api/s/%s/stat/anomalies" % internal, None),
        ("sw_devices", "/api/s/%s/stat/device-basic" % internal, None),

        ("clients_stats_SKIP", "/api/s/%s/stat/health" % internal, None),
        ("devices_stats", "/api/s/%s/stat/device" % internal, None),
        ("health", "/api/s/%s/stat/health" % internal, None),
        ("events", "/api/s/%s/stat/event?within=24&_limit=200" % internal, None),
        ("alarms", "/api/s/%s/stat/alarm" % internal, None),
        ("ips_events", "/api/s/%s/stat/ips/event" % internal, {"start": (now - 7 * 86400) * 1000, "end": now * 1000, "_limit": 500}),
        ("neighbours", "/api/s/%s/stat/rogueap?within=24" % internal, None),
        ("hourly_site", "/api/s/%s/stat/report/hourly.site" % internal,
         {"attrs": ["wan-tx_bytes", "wan-rx_bytes", "num_sta", "time"], "start": (now - 86400) * 1000, "end": now * 1000}),
        ("hourly_ap", "/api/s/%s/stat/report/hourly.ap" % internal,
         {"attrs": ["num_sta", "time", "tx_retries", "satisfaction"], "start": (now - 86400) * 1000, "end": now * 1000}),
        ("site_dpi", "/api/s/%s/stat/sitedpi" % internal, {"type": "by_app"}),
        ("traffic_v2", "/v2/api/site/%s/traffic?start=%d&end=%d&includeTrafficUsage=true" % (internal, (now - 7 * 86400) * 1000, now * 1000), None),
        ("dashboard_v2", "/v2/api/site/%s/aggregated-dashboard?historySeconds=86400" % internal, None),
        ("wifi_v2", "/v2/api/site/%s/wifiman/connectivity" % internal, None),
        ("system_log_v2", "/v2/api/site/%s/system-log/critical" % internal,
         {"timestampFrom": (now - 7 * 86400) * 1000, "timestampTo": now * 1000, "pageNumber": 0, "pageSize": 50}),
    ]
    for name, path, body in tests:
        code, data = call(base + path, key, body)
        res["results"][name] = {"code": code, "shape": shape(data) if code.startswith("2") else (data if isinstance(data, str) else shape(data))}
        time.sleep(0.6)
    with open(out_path, "w") as f:
        json.dump(res, f, indent=1)
    return res
