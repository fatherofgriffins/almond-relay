"""One-off probe (8 Dec 2026): what camera (UniFi Protect), ad-blocking and power data the console exposes
through Site Manager's connector. Writes a small summary of shapes and counts to OUT/probe/<site>.json, which is
encrypted with the readings. Runs only while collector/probe.on exists. Never stores IP or MAC addresses."""
import json, os, re, time
import almond_deep as D

MACIP = re.compile(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}|\b\d{1,3}(\.\d{1,3}){3}\b", re.I)


def keys(o):
    if isinstance(o, dict):
        return sorted(o.keys())[:80]
    if isinstance(o, list):
        return {"len": len(o), "first": keys(o[0]) if o else None}
    return type(o).__name__


def scrub(o, depth=0):
    if depth > 4:
        return "…"
    if isinstance(o, dict):
        return {k: scrub(v, depth + 1) for k, v in list(o.items())[:60] if not re.search(r"mac|ip|host|serial|token|key|password|secret|uuid|id$", k, re.I)}
    if isinstance(o, list):
        return [scrub(x, depth + 1) for x in o[:3]]
    if isinstance(o, str):
        return "<str>" if MACIP.search(o) else o[:80]
    return o


def run(key, host_id, site, label, out_dir):
    if not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe.on")):
        return
    base = "%s/v1/connector/consoles/%s/proxy" % (D.API, host_id)
    if not site:
        s = D.call(base + "/network/integration/v1/sites", key) or {}
        site = next((x.get("internalReference") for x in (s.get("data") or []) if x.get("internalReference")), "default")
    now = int(time.time())
    res = {"site": label, "at": now}

    def get(path, body=None):
        r = D.call(base + path, key, body)
        time.sleep(0.4)
        return r

    # --- Protect ---
    for p in ["/protect/integration/v1/meta/info", "/protect/integration/v1/cameras", "/protect/integration/v1/nvrs"]:
        r = get(p)
        res[p] = {"ok": r is not None, "shape": keys(r if not isinstance(r, dict) or "data" not in r else r["data"])}
        if isinstance(r, list) and r:
            res[p]["sample"] = scrub(r[0])
    b = get("/protect/api/bootstrap")
    res["bootstrap_ok"] = b is not None
    if isinstance(b, dict):
        res["bootstrap_keys"] = keys(b)
        nvr = b.get("nvr") or {}
        res["nvr_keys"] = keys(nvr)
        res["nvr_storage"] = scrub({k: nvr.get(k) for k in ("storageInfo", "systemInfo", "recordingRetentionDurationMs", "storageStats", "isRecordingDisabled", "isStationPaused", "uptime", "lastStart", "upSince")})
        cams = b.get("cameras") or []
        res["cameras_n"] = len(cams)
        if cams:
            res["camera_keys"] = keys(cams[0])
            res["camera_sample"] = scrub({k: cams[0].get(k) for k in ("name", "state", "isConnected", "isRecording", "isMotionDetected", "lastSeen", "upSince", "connectedSince", "recordingSettings", "stats", "isDark", "lastMotion", "type", "marketName", "wiredConnectionState", "wifiConnectionState", "phyRate", "isWirelessUplinkEnabled")})
    # --- Network: ad blocking / content filtering ---
    dash = get("/network/v2/api/site/%s/aggregated-dashboard?historySeconds=86400" % site) or {}
    res["dash_keys"] = keys(dash)
    res["cybersecure"] = scrub(dash.get("cybersecure"))
    for k in list(dash.keys()):
        if re.search(r"ad|block|filter|dns|content|security|threat|honey|power|ups|uptime", k, re.I):
            res["dash." + k] = scrub(dash.get(k))
    st = get("/network/api/s/%s/rest/setting" % site) or {}
    rows = st.get("data") or []
    res["settings_keys"] = [r.get("key") for r in rows][:80]
    for r in rows:
        if r.get("key") in ("ips", "dpi", "ad_blocking", "content_filtering", "usg", "global_nat", "teleport"):
            res["setting." + r.get("key")] = scrub({k: v for k, v in r.items() if re.search(r"ad|block|filter|enabled|ips|dns|honey|mode", k, re.I)})
    for p in ["/network/v2/api/site/%s/content-filtering" % site, "/network/v2/api/site/%s/ad-blocking" % site,
              "/network/v2/api/site/%s/adblock/stats" % site, "/network/v2/api/site/%s/security/stats" % site]:
        r = get(p)
        res[p] = {"ok": r is not None, "shape": keys(r), "sample": scrub(r if not isinstance(r, list) else r[:2])}
    # syslog categories over 24 h (what kinds of events exist)
    cats = {}
    for kind in ("all", "threat-alert", "security", "triggers", "device-alert", "admin-activity", "client-alert", "update-alert"):
        r = D.call(base + "/network/v2/api/site/%s/system-log/%s" % (site, kind), key,
                   {"timestampFrom": (now - 7 * 86400) * 1000, "timestampTo": now * 1000, "pageNumber": 0, "pageSize": 100})
        time.sleep(0.4)
        if r is None:
            cats[kind] = None
            continue
        c = {}
        for e in r.get("data") or []:
            k2 = "%s/%s" % (e.get("category"), e.get("key") or e.get("event") or e.get("subcategory"))
            c[k2] = c.get(k2, 0) + 1
        cats[kind] = {"total": r.get("total_element_count"), "kinds": c,
                      "sample_keys": keys((r.get("data") or [{}])[0])}
    res["syslog"] = cats
    # ips events: what categories / actions exist (for a threats vs ads split)
    r = D.call(base + "/network/api/s/%s/stat/ips/event" % site, key, {"start": (now - 30 * 86400) * 1000, "end": now * 1000, "_limit": 3000}) or {}
    ev = r.get("data") or []
    agg = {}
    for e in ev:
        for f in ("inner_alert_category", "catname", "event_type", "inner_alert_action", "key", "subsystem", "app_proto"):
            v = e.get(f)
            if v is not None:
                agg.setdefault(f, {})
                agg[f][str(v)[:60]] = agg[f].get(str(v)[:60], 0) + 1
    res["ips_events"] = {"n": len(ev), "fields": agg, "keys": keys(ev[0]) if ev else None}
    # devices: uptimes (for power cuts) and anything that looks like a UPS
    devs = (D.call(base + "/network/api/s/%s/stat/device" % site, key) or {}).get("data") or []
    res["devices"] = [{"type": d.get("type"), "model": d.get("model"), "uptime": d.get("uptime"), "state": d.get("state"),
                       "ups_like": bool(re.search(r"ups|battery", json.dumps({k: d.get(k) for k in ("model", "type", "model_in_lts")}), re.I)),
                       "battery_keys": [k for k in d.keys() if re.search(r"batt|ups|power|runtime", k, re.I)][:20]} for d in devs]
    os.makedirs(os.path.join(out_dir, "probe"), exist_ok=True)
    with open(os.path.join(out_dir, "probe", re.sub(r"[^A-Za-z0-9]", "_", label) + ".json"), "w") as f:
        json.dump(res, f, indent=1, default=str)
