"""Both internet lines, their load-balancing settings and the log of drops and switch-overs (15 Dec 2026).
Read-only. IP and MAC addresses, logins and passwords are dropped here, before anything is saved.
While collector/wanprobe.on exists, a cleaned copy of what the console returned goes to out/probe/wan-<clientId>.json."""
import json, os, re, time
import almond_deep as D

HERE = os.path.dirname(os.path.abspath(__file__))
MAC = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b", re.I)
IP4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
IP6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f:]*\b", re.I)
SECRET = re.compile(r"^x_|pass|secret|token|username|login|private|psk|cookie|serial|fingerprint|anon|certificate|_key$|ssh", re.I)


def clean(o, depth=0):
    if depth > 9:
        return "..."
    if isinstance(o, dict):
        return {clean(str(k)): clean(v, depth + 1) for k, v in o.items() if not SECRET.search(str(k))}
    if isinstance(o, list):
        return [clean(v, depth + 1) for v in o[:400]]
    if isinstance(o, str):
        return IP6.sub("<ip6>", IP4.sub("<ip>", MAC.sub("<mac>", o)))[:400]
    return o


def site_of(base, key):
    s = D.call(base + "/integration/v1/sites", key) or {}
    return next((x.get("internalReference") for x in (s.get("data") or []) if x.get("internalReference")), "default")


def probe(key, host_id, cid, out_dir):
    if not os.path.exists(os.path.join(HERE, "wanprobe.on")):
        return
    base = "%s/v1/connector/consoles/%s/proxy/network" % (D.API, host_id)
    site = site_of(base, key)
    now = int(time.time() * 1000)
    c, v2 = base + "/api/s/%s" % site, base + "/v2/api/site/%s" % site
    res = {"at": now}

    def g(name, url, body=None, f=None):
        r = D.call(url, key, body)
        try:
            r = f(r) if (f and r) else r
        except Exception as e:
            r = {"filterError": str(e)[:100]}
        res[name] = clean(r)
        time.sleep(0.5)
    rows = lambda r: (r.get("data") or []) if isinstance(r, dict) else r
    g("wanconf", c + "/rest/networkconf", f=lambda r: [x for x in rows(r) if "wan" in str(x.get("purpose"))])
    g("gateway", c + "/stat/device", f=lambda r: [{k: v for k, v in d.items() if re.search(r"wan|uplink|uptime|speedtest|failover|geo|^name$|^model$|version|system-stats|isp|active", k)}
                                                   for d in rows(r) if d.get("type") in ("udm", "ugw", "uxg", "ucg", "ux", "udr")])
    g("health", c + "/stat/health")
    g("settings", c + "/rest/setting", f=lambda r: [x for x in rows(r) if re.search(r"wan|usg|balanc|failover|speed|auto_speedtest|connectivity|teleport|sla", str(x.get("key")))])
    g("routes", v2 + "/trafficroutes")
    g("rules", v2 + "/trafficrules")
    for n in ("wan/load-balancing/status", "wan/load-balancing/configuration", "wan/load-balancing", "wan-load-balancing", "wan/networks", "wan/enriched-configuration",
              "wan/slas", "wan-slas", "wan/defaults", "wan/status", "wan/isp-status", "internet/health", "speedtest"):
        g("v2:" + n, v2 + "/" + n)
    for w in ("WAN", "WAN2"):
        g("isp:" + w, v2 + "/wan/%s/isp-status" % w)
        g("netuse:" + w, v2 + "/wan/%s/net-isp" % w)
    for secs in (86400, 2592000):
        g("dash%d" % secs, v2 + "/aggregated-dashboard?historySeconds=%d" % secs,
          f=lambda r: {k: v for k, v in r.items() if re.search(r"wan|speed|internet|isp", k)})
    g("speedhist", c + "/stat/report/archive.speedtest", {"attrs": ["xput_download", "xput_upload", "latency", "time", "interface_name", "wan_networkgroup"], "start": now - 30 * 86400000, "end": now})
    g("daily", c + "/stat/report/daily.gw", {"attrs": ["time", "wan-tx_bytes", "wan-rx_bytes", "wan2-tx_bytes", "wan2-rx_bytes", "latency_avg", "wan-latency_avg", "wan2-latency_avg"], "start": now - 31 * 86400000, "end": now})
    g("hourly", c + "/stat/report/hourly.gw", {"attrs": ["time", "wan-tx_bytes", "wan-rx_bytes", "wan2-tx_bytes", "wan2-rx_bytes", "latency_avg"], "start": now - 7 * 86400000, "end": now})
    g("dashboard5m", c + "/stat/dashboard?scale=5minutes")
    logs, seen, total = [], {}, None
    for pg in range(30):
        r = D.call(v2 + "/system-log/all", key, {"timestampFrom": now - 30 * 86400000, "timestampTo": now, "pageNumber": pg, "pageSize": 100})
        if not r:
            break
        for e in r.get("data") or []:
            k = "%s/%s" % (e.get("category"), e.get("key") or e.get("event"))
            seen[k] = seen.get(k, 0) + 1
            if re.search(r"wan|internet|isp|failover|load.?balanc|latency|packet", json.dumps([e.get("category"), e.get("subcategory"), e.get("key"), e.get("event"), e.get("title_raw"), e.get("message_raw"), e.get("title")]), re.I):
                logs.append(e)
        total = r.get("total_element_count")
        if pg + 1 >= int(D.n(r.get("total_page_count"), 1)):
            break
        time.sleep(0.4)
    res["log"], res["logKinds"], res["logTotal"] = clean(logs), seen, total
    g("eventsOld", c + "/stat/event?_limit=3000&within=720", f=lambda r: [x for x in rows(r) if re.search(r"wan|failover|internet", str(x.get("key")), re.I)])
    os.makedirs(os.path.join(out_dir, "probe"), exist_ok=True)
    json.dump(res, open(os.path.join(out_dir, "probe", "wan-%s.json" % cid), "w"), indent=1)


# ---------- the summary that goes in the site's record ("lines") ----------
def _n(v, d=0.0):
    return D.n(v, d)


def _secs(s):
    """'2m 34s' -> 154"""
    t = 0
    for q, u in re.findall(r"(\d+)\s*([dhms])", str(s or "")):
        t += int(q) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[u]
    return t or None


def collect(key, host_id):
    """Both internet lines, side by side. False when the site has only one line in use (a spare WAN port that is set up but has
    nothing on it doesn't count); None when the console couldn't be read, so nothing can be said either way.
    UniFi calls its average rates 'bps' but they are BYTES per second (checked 15 Dec 2026 against the 30-day totals)."""
    base = "%s/v1/connector/consoles/%s/proxy/network" % (D.API, host_id)
    site = site_of(base, key)
    now = int(time.time() * 1000)
    c, v2 = base + "/api/s/%s" % site, base + "/v2/api/site/%s" % site
    rows = lambda r: (r.get("data") or []) if isinstance(r, dict) else (r or [])
    cfg = D.call(v2 + "/wan/load-balancing/configuration", key)
    if not isinstance(cfg, dict):
        return None
    wans = cfg.get("wan_interfaces") or []
    if len(wans) < 2:
        return False
    time.sleep(0.4)
    state = {w.get("wan_networkgroup"): w.get("state") for w in (D.call(v2 + "/wan/load-balancing/status", key) or {}).get("wan_interfaces") or []}
    conf = {w.get("wan_networkgroup"): w for w in rows(D.call(c + "/rest/networkconf", key)) if w.get("purpose") == "wan"}
    gw = next((d for d in rows(D.call(c + "/stat/device", key)) if d.get("type") in ("udm", "ugw", "uxg", "ucg", "ux", "udr")), {})
    time.sleep(0.4)
    d1 = D.call(v2 + "/aggregated-dashboard?historySeconds=86400", key) or {}
    time.sleep(0.4)
    d30 = D.call(v2 + "/aggregated-dashboard?historySeconds=2592000", key) or {}
    if not gw or not d30.get("wan_activity"):
        return None
    moved30 = {g: sum(_n((v.get("summary") or {}).get(k)) for k in ("rx_bytes", "tx_bytes"))
               for g, v in ((d30.get("wan_activity") or {}).get("activity_by_network_group") or {}).items()}
    wans = [w for w in wans if (gw.get("last_wan_status") or {}).get(w.get("wan_networkgroup")) == "online"
            or moved30.get(w.get("wan_networkgroup"), 0) > 50e6]
    if len(wans) < 2:
        return False
    routes = D.call(v2 + "/trafficroutes", key)
    by = lambda db, k1, k2: {x.get("network_group"): x for x in (db.get(k1) or {}).get(k2) or []}
    act = lambda db: (db.get("wan_activity") or {}).get("activity_by_network_group") or {}
    h30, det = by(d30, "wan_history", "wan_history_details"), by(d30, "wan", "wan_details")
    speed = {x.get("wan_networkgroup"): x for x in (d30.get("speed_test") or {}).get("data") or [] if x.get("download_mbps")}
    order = sorted(wans, key=lambda w: int(_n(w.get("priority"), 9)))
    order = order[:2]
    groups = [w.get("wan_networkgroup") for w in order]
    nm = {w.get("wan_networkgroup"): w.get("name") for w in order}

    # the console's own log, last 30 days
    logs, boots = [], []
    for pg in range(40):
        r = D.call(v2 + "/system-log/all", key, {"timestampFrom": now - 30 * 86400000, "timestampTo": now, "pageNumber": pg, "pageSize": 100})
        if not r:
            break
        for e in r.get("data") or []:
            if e.get("category") == "INTERNET_AND_WAN":
                p = e.get("parameters") or {}
                v = lambda k: (p.get(k) or {}).get("name")
                g = {"WAN1": "WAN"}.get(v("WAN_ID"), v("WAN_ID"))
                logs.append({"t": int(_n(e.get("timestamp"))), "k": re.sub(r"_2$", "", str(e.get("key"))), "g": g,
                             "ms": int(_n(v("LATENCY"))) or None, "sec": _secs(v("DURATION")),
                             "to": (p.get("REDISTRIBUTED_WAN_NAME") or {}).get("name")})
            elif e.get("category") == "SOFTWARE_UPDATES":
                boots.append({"t": int(_n(e.get("timestamp"))), "k": str(e.get("key"))})
        if pg + 1 >= int(_n(r.get("total_page_count"), 1)):
            break
        time.sleep(0.4)
    boot = now - int(_n(gw.get("uptime"))) * 1000 if gw.get("uptime") else None

    ev = []
    for g in groups:
        for x in (h30.get(g) or {}).get("downtime_history") or []:
            t, sec = int(_n(x.get("timestamp"))), int(_n(x.get("downtime_in_seconds")))
            near = [l for l in logs if l["g"] == g and t - 5000 <= l["t"] <= t + sec * 1000 + 120000]
            moved = next((l["to"] for l in near if l["k"] == "NETWORK_WAN_FAILED_REDISTRIBUTED_TO_ONE" and l["to"]), None)
            if not moved and any(l["k"] == "NETWORK_WAN_LOAD_BALANCING_DEGRADED" for l in near) and len(groups) == 2:
                moved = next(nm[q] for q in groups if q != g)
            ev.append({"t": t, "line": nm[g], "type": "down", "sec": sec, "moved": moved, "logged": bool(near),
                       "restart": bool(boot and abs(t - boot) < 10 * 60000)})
    for l in logs:
        ty = {"ISP_PACKET_LOSS": "loss", "ISP_HIGH_LATENCY": "slow"}.get(l["k"])
        if ty and l["g"] in nm:
            ev.append({"t": l["t"], "line": nm[l["g"]], "type": ty, "ms": l["ms"]})
    ev.sort(key=lambda e: -e["t"])
    downs = [e for e in ev if e["type"] == "down"]
    both = sum(1 for a in downs for b in downs if a["line"] == nm[groups[0]] and b["line"] != a["line"]
               and a["t"] < b["t"] + b["sec"] * 1000 and b["t"] < a["t"] + a["sec"] * 1000)

    out = []
    for i, w in enumerate(order):
        g = w.get("wan_networkgroup")
        us = (gw.get("uptime_stats") or {}).get(g) or {}
        port = gw.get("wan1" if g == "WAN" else g.lower()) or {}
        s30, s1 = (act(d30).get(g) or {}), (act(d1).get(g) or {})
        tot = lambda s: _n((s.get("summary") or {}).get("rx_bytes")) + _n((s.get("summary") or {}).get("tx_bytes"))
        lat = [_n(h.get("avg_latency_ms")) for h in s30.get("history") or [] if h.get("avg_latency_ms") is not None]
        pl = [_n(h.get("avg_packet_loss_pct")) for h in s30.get("history") or [] if h.get("avg_packet_loss_pct") is not None]
        mine = [e for e in downs if e["line"] == nm[g]]
        isp = D.call(v2 + "/wan/%s/isp-status" % g, key) or {}
        time.sleep(0.4)
        sp, cf = speed.get(g) or {}, conf.get(g) or {}
        out.append({"name": nm[g], "label": "WAN %d" % (i + 1 if g not in ("WAN", "WAN2") else (1 if g == "WAN" else 2)), "weight": w.get("weight"), "priority": w.get("priority"),
                    "state": state.get(g), "online": (gw.get("last_wan_status") or {}).get(g) == "online",
                    "port": port.get("port_idx"), "linkMbps": port.get("speed"), "latency": us.get("latency_average"),
                    "uptime24": round(_n(us.get("availability")), 2) if us.get("availability") is not None else None,
                    "uptime30": round(100 - sum(e["sec"] for e in mine) / 25920.0, 3),
                    "drops30": len(mine), "downSec30": sum(e["sec"] for e in mine), "longestSec": max([e["sec"] for e in mine] or [0]),
                    "latency30": round(sum(lat) / len(lat), 1) if lat else None, "loss30": round(sum(pl) / len(pl), 2) if pl else None,
                    "latencyLimit": (isp.get("wan_status") or {}).get("latency_threshold"),
                    "gb30": round(tot(s30) / 1e9, 1), "gb24": round(tot(s1) / 1e9, 1),
                    "gbMonth": round(_n(((det.get(g) or {}).get("stats") or {}).get("monthly_bytes")) / 1e9, 1),
                    "smartQueues": bool(cf.get("wan_smartq_enabled")), "sla": cf.get("wan_sla") or "Auto",
                    "checks": sorted({str(m.get("type")) for m in us.get("alerting_monitors") or []}),
                    "speedTest": {"down": sp.get("download_mbps"), "up": sp.get("upload_mbps")} if sp else None})

    def series(db, secs):
        pts = {}
        for i, g in enumerate(groups[:2]):
            hist = (act(db).get(g) or {}).get("history") or []
            st = (_n(hist[1].get("timestamp")) - _n(hist[0].get("timestamp"))) / 1000 if len(hist) > 1 else 0
            for h in hist:
                t = int(_n(h.get("timestamp")) / 1000) // secs * secs
                p = pts.setdefault(t, [[], [], [], [], 0.0, 0.0])
                if h.get("avg_latency_ms") is not None:
                    p[i].append(_n(h.get("avg_latency_ms")))
                p[2 + i].append(_n(h.get("avg_packet_loss_pct")))
                p[4 + i] += (_n(h.get("avg_rx_rate_bps")) + _n(h.get("avg_tx_rate_bps"))) * st / 1e9
        avg = lambda v: round(sum(v) / len(v), 1) if v else None
        return [[t, avg(p[0]), avg(p[1]), max(p[2] or [0]), max(p[3] or [0]), round(p[4], 3), round(p[5], 3)] for t, p in sorted(pts.items())]
    return {"at": now, "mode": cfg.get("mode"), "lines": out, "events": ev[:120], "bothDown": both, "lastRestart": boot,
            "updates": sorted(boots, key=lambda b: -b["t"])[:10], "logDays": 30,
            "routes": len(rows(routes)), "cols": ["t", "lat1", "lat2", "loss1", "loss2", "gb1", "gb2"],
            "s24": series(d1, 1800), "s30": series(d30, 28800)}
