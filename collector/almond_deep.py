"""Richer, read-only network data from the console (through Site Manager's connector):
Wi-Fi experience, signal and interference per access point, drops, connection success,
neighbouring networks, internet speed tests and outages, threat protection, and usage by
type of application. Everything is reduced to network-level numbers here, before it is
saved: no names, MAC or IP addresses of anyone's devices."""
import json
import re
import subprocess
import time

API = "https://api.ui.com"
# UniFi application categories (used for "activity by type of app")
CATS = {0: "Messaging", 1: "File sharing (P2P)", 3: "File transfer", 4: "Streaming video & music", 5: "Email & work apps",
        6: "Calls (VoIP)", 7: "Databases", 8: "Gaming", 9: "Network management", 10: "Remote access", 11: "VPNs & proxies",
        12: "Finance", 13: "Web browsing", 14: "Software updates", 15: "Web chat", 17: "Business apps",
        18: "Network services", 19: "Network services", 20: "Network services", 23: "Other", 24: "Social media", 255: "Unidentified"}
BANDS = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz", "2G": "2.4 GHz", "5G": "5 GHz", "6G": "6 GHz",
         "2.4GHz": "2.4 GHz", "5GHz": "5 GHz", "6GHz": "6 GHz"}


def call(url, key, body=None):
    cfg = 'url = "%s"\nheader = "X-API-KEY: %s"\nheader = "Accept: application/json"\n' % (url, key)
    if body is not None:
        cfg += 'header = "Content-Type: application/json"\nrequest = "POST"\ndata = "%s"\n' % json.dumps(body).replace('"', '\\"')
    p = subprocess.run(["curl", "-sS", "--max-time", "40", "-w", "\n%{http_code}", "-K", "-"], input=cfg.encode(), capture_output=True)
    out, _, code = p.stdout.decode(errors="ignore").rpartition("\n")
    if not code.startswith("2"):
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def mbps(v):
    """UniFi's "avg_rx_rate_bps" fields hold BYTES per second despite the name (checked 15 Dec 2026: summed over 30 days they
    match rx_bytes exactly). Always use this to show a rate, so charts are in real megabits per second."""
    return round(n(v) * 8 / 1e6, 1)


def n(v, d=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return d



# ---- devices having to resend (for Shaun's own app; never MAC or IP addresses) ----
import hashlib
import re as _re
KINDS = [
    ("camera", r"hikvision|dahua|reolink|axis|arlo|eufy|annke|uniview|hanwha|ezviz|camera|\bcam\b|cam\d|doorbell|\bnvr\b|\bring\b|\bg[3-6][ -]"),
    ("speaker", r"sonos|bose|denon|marantz|bluesound|naim|heos|\bamp\b|sub\b"),
    ("tv / streamer", r"\btv\b|bravia|roku|apple ?tv|\bsky\b|fire ?tv|chromecast|shield|freeview"),
    ("smart home", r"nest|\bhive\b|tado|philips|\bhue\b|shelly|lutron|ecobee|myq|tuya|espressif|sonoff|wiz\b|ring ?chime"),
    ("printer", r"printer|epson|brother|canon|\bhp\b|hewlett"),
    ("games console", r"sony interactive|playstation|\bps[45]\b|nintendo|xbox"),
    ("appliance", r"miele|bosch|neff|siemens|\bsmeg\b|dyson|roborock|irobot|roomba|ecovacs|wallbox|zappi|myenergi|tesla"),
]
LABEL = {"camera": "Camera", "speaker": "Speaker", "tv / streamer": "TV or streamer", "smart home": "Smart-home device",
         "printer": "Printer", "games console": "Games console", "appliance": "Appliance",
         "personal": "Phone, laptop or other device"}


def _kind(name, oui):
    t = ("%s %s" % (name or "", oui or "")).lower()
    for k, rx in KINDS:
        if _re.search(rx, t):
            return k
    if "ubiquiti" in (oui or "").lower():
        return "camera"   # Ubiquiti Wi-Fi clients are almost always UniFi cameras or doorbells
    return "personal"


def _cause(retry, sig, band, kind):
    if sig is not None and sig <= -72:
        fix = "wire it, move the nearest access point or add one closer" if kind == "camera" else "move it or add an access point nearer"
        return "Weak signal (%d dBm): it's on the edge of coverage. Fix: %s." % (sig, fix)
    if band == "2.4 GHz" and retry >= 20 and kind in ("camera", "smart home", "appliance"):
        return "Signal is fine but the 2.4 GHz band is busy (these devices only use 2.4 GHz). Fix: tune the 2.4 GHz channels and power on nearby access points, or move them onto their own smart-home network."
    if band == "2.4 GHz" and retry >= 20:
        return "Signal is fine but the 2.4 GHz band is busy: interference or an older Wi-Fi chip. Try 5 GHz if it supports it, or tune the 2.4 GHz channel."
    if retry >= 20:
        return "Good signal yet still resending: most likely the device itself (firmware, old or poor Wi-Fi chip) or something close to it causing interference."
    return "Some resends: worth keeping an eye on."


def struggling(sta, apn, limit=12):
    rows, checked = [], 0
    for c in sta:
        if c.get("is_wired"):
            continue
        att = n(c.get("wifi_tx_attempts"))
        pct = c.get("wifi_tx_retries_percentage")
        if pct is not None:
            pct = n(pct)
        elif att:
            pct = 100.0 * n(c.get("tx_retries")) / att
        if pct is None or att < 300:
            continue
        checked += 1
        if pct < 10:
            continue
        sig = c.get("signal")
        sig = int(n(sig)) if sig is not None else None
        band = BANDS.get(c.get("radio"), c.get("radio"))
        name = c.get("name") or c.get("hostname") or ""
        # some appliances (e.g. Miele) put their hardware address in their name: keep the name, show only the last 4
        name = _re.sub(r"[-_ ]?([0-9A-Fa-f]{10,})", lambda m: " (…%s)" % m.group(1)[-4:].upper(), name).strip()
        oui = (c.get("oui") or "").strip()
        k = _kind(name, oui)
        rows.append({"id": hashlib.sha256(str(c.get("mac")).encode()).hexdigest()[:8],
                     "name": name or ("%s device" % (oui or "Unnamed")), "kind": k, "maker": oui[:30] or None,
                     "ap": apn.get(c.get("ap_mac")) or "", "band": band, "channel": c.get("channel"),
                     "signal": sig, "retry": round(pct, 1),
                     "experience": c.get("satisfaction") if n(c.get("satisfaction"), -1) >= 0 else None,
                     "txMbps": round(n(c.get("tx_rate")) / 1000) if c.get("tx_rate") else None,
                     "uptimeH": round(n(c.get("uptime")) / 3600, 1) if c.get("uptime") else None,
                     "cause": _cause(pct, sig, band, k)})
    rows.sort(key=lambda r: -r["retry"])
    return {"checked": checked, "devices": rows[:limit]}


# UniFi models whose network port is 10/100 by design: 100 Mbps is their full speed, not a fault.
FAST_ETH_ONLY = {"U2HSR", "U2O", "BZ2", "BZ2LR", "U2S48", "U2L48", "U2M", "U2IW", "U2Sv2", "U2Lv2"}


def max_link(d):
    """Fastest link this device's own port supports (Mbps), or None if unknown."""
    if str(d.get("model") or "") in FAST_ETH_ONLY:
        return 100
    ms = int(n((d.get("uplink") or {}).get("max_speed")))
    return ms or None


def collect(key, host_id):
    base = "%s/v1/connector/consoles/%s/proxy/network" % (API, host_id)
    s = call(base + "/integration/v1/sites", key) or {}
    site = next((x.get("internalReference") for x in (s.get("data") or []) if x.get("internalReference")), "default")
    now = int(time.time())
    out = {"ok": False}
    devs = (call(base + "/api/s/%s/stat/device" % site, key) or {}).get("data") or []
    time.sleep(0.5)
    dash = call(base + "/v2/api/site/%s/aggregated-dashboard?historySeconds=86400" % site, key) or {}
    time.sleep(0.5)
    rogue = (call(base + "/api/s/%s/stat/rogueap?within=24" % site, key) or {}).get("data") or []
    time.sleep(0.5)
    traffic = call(base + "/v2/api/site/%s/traffic?start=%d&end=%d&includeTrafficUsage=true" % (site, (now - 7 * 86400) * 1000, now * 1000), key) or {}
    if not (devs or dash):
        return out
    out["ok"] = True
    try:
        sta = (call(base + "/api/s/%s/stat/sta" % site, key) or {}).get("data") or []
        time.sleep(0.5)
        apn = {d.get("mac"): (d.get("name") or d.get("model")) for d in devs}
        out["struggling"] = struggling(sta, apn)
    except Exception as e:  # never let this stop the rest of the reading
        out["struggling"] = {"error": str(e)[:120]}

    # access points: experience, interference, busy-ness, drops, weak signal
    density = {}
    for d in (dash.get("ap_radio_density") or {}).get("density_details") or []:
        nm = (d.get("device_meta") or {}).get("name")
        rg = [g for g in d.get("radio_groups") or [] if g.get("clients_count")]
        tot = sum(n(g.get("clients_count")) for g in rg)
        for g in rg:
            density.setdefault((nm, BANDS.get(g.get("radio_filter"), g.get("radio_filter"))), {
                "signal": int(n(g.get("signal_avg"))), "weakest": int(n(g.get("weakest_clients_signal_avg")))})
        if nm and tot:
            density[nm] = {"signal": round(sum(n(g.get("signal_avg")) * n(g.get("clients_count")) for g in rg) / tot),
                           "weakest": min(n(g.get("weakest_clients_signal_avg"), 0) for g in rg)}
    aps = []
    for d in devs:
        if d.get("type") != "uap" and not d.get("is_access_point"):
            continue
        rts = d.get("radio_table_stats") or []
        an = {}
        for v in d.get("vap_table") or []:
            for k, c in (v.get("anomalies_bar_chart") or {}).items():
                an[k] = an.get(k, 0) + int(n(c))
        radios = [{"band": BANDS.get(r.get("radio"), r.get("radio")), "channel": r.get("channel"), "clients": int(n(r.get("num_sta"))),
                   "busy": int(n(r.get("cu_total"))), "interference": int(n(r.get("cu_interf"))),
                   "retry": round(n(r.get("tx_retries_pct")), 1), "experience": r.get("satisfaction") if n(r.get("satisfaction"), -1) >= 0 else None,
                   "width": r.get("bw"), "power": r.get("tx_power")}
                  for r in rts]
        nm = d.get("name") or d.get("model")
        for r in radios:
            dn = density.get((nm, r["band"])) or {}
            r["signal"], r["weakest"] = dn.get("signal"), dn.get("weakest")
        wifi_clients = sum(r["clients"] for r in radios) if radios else int(n(d.get("num_sta")))
        aps.append({"name": nm, "online": d.get("state") == 1, "clients": wifi_clients,
                    "experience": d.get("satisfaction") if n(d.get("satisfaction"), -1) >= 0 else None,
                    "signal": (density.get(nm) or {}).get("signal"), "weakestSignal": (density.get(nm) or {}).get("weakest"),
                    "weakClients": an.get("weak_signal", 0), "drops": an.get("high_wifi_drops", 0) + an.get("high_disconnect_count", 0),
                    "interference": max([r["interference"] for r in radios] or [0]), "busy": max([r["busy"] for r in radios] or [0]),
                    "retry": max([r["retry"] for r in radios] or [0]), "radios": radios,
                    "uptimeH": round(n(d.get("uptime")) / 3600, 1) if d.get("uptime") else None,
                    "uplinkMbps": (d.get("uplink") or {}).get("speed"), "uplinkMax": max_link(d), "model": d.get("model"), "eol": bool(d.get("model_in_eol")),
                    "update": bool(d.get("upgradable")), "cpu": n((d.get("system-stats") or {}).get("cpu"), None),
                    "mem": n((d.get("system-stats") or {}).get("mem"), None),
                    "issues": {"weakSignal": an.get("weak_signal", 0), "wifiDrops": an.get("high_wifi_drops", 0),
                               "disconnects": an.get("high_disconnect_count", 0), "slowWifi": an.get("high_wifi_latency", 0),
                               "lowSpeed": an.get("low_phy_rate", 0), "noAddress": an.get("no_dhcp_response", 0),
                               "dnsTimeouts": an.get("sta_dns_timeout", 0)}})
    out["aps"] = sorted(aps, key=lambda a: -a["clients"])

    # switches and the router: health, slow links and cable errors
    wired = []
    # which UniFi device hangs off each switch port (from each device's own uplink record)
    below = {}
    for d in devs:
        up = d.get("uplink") or {}
        if up.get("uplink_device_name") and up.get("uplink_remote_port") is not None:
            below[(up.get("uplink_device_name"), int(n(up.get("uplink_remote_port"))))] = d
    for d in devs:
        if d.get("type") not in ("usw", "udm", "ugw", "uxg", "ux") and not (d.get("type") == "uap" and d.get("port_table") and len(d.get("port_table")) > 2):
            continue
        ports, slow, errs = d.get("port_table") or [], [], []
        for pt in ports:
            if not pt.get("up"):
                continue
            sp = int(n(pt.get("speed")))
            nm2 = pt.get("name") or ("Port %s" % pt.get("port_idx"))
            if sp and sp < 1000:
                dn = below.get((d.get("name") or d.get("model"), int(n(pt.get("port_idx")))))
                ent = {"port": nm2, "mbps": sp}
                if dn:
                    ml = max_link(dn)
                    ent.update({"device": dn.get("name") or dn.get("model"), "model": dn.get("model"),
                                "deviceMax": ml, "expected": bool(ml and sp >= ml), "eol": bool(dn.get("model_in_eol"))})
                slow.append(ent)
            pk = n(pt.get("rx_packets")) + n(pt.get("tx_packets"))
            er = n(pt.get("rx_errors")) + n(pt.get("tx_errors"))
            if pk > 10000 and er / pk > 0.001:
                errs.append({"port": nm2, "pct": round(100 * er / pk, 2)})
        ss = d.get("system-stats") or {}
        temps = [n(t.get("value")) for t in d.get("temperatures") or [] if t.get("value") is not None]
        wired.append({"name": d.get("name") or d.get("model"), "model": d.get("model"), "type": d.get("type"),
                      "online": d.get("state") == 1, "eol": bool(d.get("model_in_eol")), "update": bool(d.get("upgradable")),
                      "cpu": n(ss.get("cpu"), None), "mem": n(ss.get("mem"), None),
                      "temp": max(temps) if temps else (n(d.get("general_temperature"), None)),
                      "portsUp": sum(1 for pt in ports if pt.get("up")), "ports": len(ports), "slowPorts": slow, "errorPorts": errs,
                      "uptimeH": round(n(d.get("uptime")) / 3600, 1) if d.get("uptime") else None})
    out["wired"] = wired
    out["uptimes"] = [{"name": d.get("name") or d.get("model"), "type": d.get("type"), "uptime": d.get("uptime"),
                       "online": d.get("state") == 1, "uplink": ((d.get("uplink") or {}).get("uplink_device_name"))} for d in devs]
    ups = [d for d in devs if "ups" in str(d.get("model") or "").lower() or "ups" in str(d.get("type") or "").lower() or d.get("battery_percentage") is not None]
    if ups:
        u = ups[0]
        out["ups"] = {"name": u.get("name") or u.get("model"), "online": u.get("state") == 1,
                      "batteryPct": u.get("battery_percentage") or u.get("battery_level"), "runtimeMin": round(n(u.get("battery_runtime") or u.get("runtime")) / 60) or None,
                      "onBattery": bool(u.get("on_battery") or u.get("is_on_battery"))}
    rt = (dash.get("wan_routability_info") or [{}])[0] if dash.get("wan_routability_info") else {}
    out["doubleNat"] = (rt.get("double_nat_type") or "").upper() not in ("", "NONE", "NO_DOUBLE_NAT", "NOT_DETECTED")
    out["doubleNatType"] = rt.get("double_nat_type")

    # events in the last 24 hours and threats in the last 7 days (counts and types only)
    def syslog(kind, secs, pages=5):
        rows = []
        for pg in range(pages):
            r = call(base + "/v2/api/site/%s/system-log/%s" % (site, kind), key,
                     {"timestampFrom": (now - secs) * 1000, "timestampTo": now * 1000, "pageNumber": pg, "pageSize": 100})
            if not r:
                break
            rows += r.get("data") or []
            if pg + 1 >= int(n(r.get("total_page_count"), 1)):
                break
            time.sleep(0.4)
        return rows
    ev, upd = {}, []
    day = syslog("all", 86400, pages=10)
    for e in day:
        k = "%s / %s" % (e.get("category") or "?", e.get("key") or e.get("event") or e.get("subcategory") or "?")
        ev[k] = ev.get(k, 0) + 1
        if (e.get("category") or "") == "SOFTWARE_UPDATES" or "FIRMWARE" in str(e.get("key") or ""):
            upd.append(int(n(e.get("timestamp"))))
    try:
        import almond_devices
        out["devices7d"] = almond_devices.build(key, base, site, sta, apn, traffic, day)
    except Exception as e:  # never let this stop the rest of the reading
        out["devices7d"] = {"error": str(e)[:120]}
    out["updates24h"] = sorted(upd)[-50:]
    out["events24h"] = dict(sorted(ev.items(), key=lambda x: -x[1])[:25])
    try:
        da = syslog("device-alert", 30 * 86400, pages=10)
        out["deviceAlerts"] = [{"t": int(n(e.get("timestamp"))), "key": e.get("key"), "target": (e.get("target") or {}).get("name") if isinstance(e.get("target"), dict) else None}
                               for e in da if e.get("key") in ("DEVICE_UNREACHABLE_WITH_DOWNLINKS_V2", "DEVICE_UNREACHABLE", "DEVICE_RECONNECTED_WITH_DOWNLINKS", "DEVICE_RECONNECTED", "DEVICE_RESTARTED", "DEVICE_UPGRADED", "FIRMWARE_UPDATED_V2")][:300]
    except Exception:
        out["deviceAlerts"] = []
    th = syslog("threat-alert", 7 * 86400)
    sev, kinds = {}, {}
    for e in th:
        sev[e.get("severity") or "?"] = sev.get(e.get("severity") or "?", 0) + 1
        k = e.get("subcategory") or e.get("key") or e.get("event") or "?"
        kinds[k] = kinds.get(k, 0) + 1
    out["threats7d"] = {"count": len(th), "bySeverity": sev, "byType": dict(sorted(kinds.items(), key=lambda x: -x[1])[:8]),
                        "last": max([int(n(e.get("timestamp"))) for e in th] or [0]) or None}

    # where threats came from (country / city / coordinates only, never IP addresses)
    geo, first_keys = {}, None
    try:
        r = call(base + "/api/s/%s/stat/ips/event" % site, key, {"start": (now - 30 * 86400) * 1000, "end": now * 1000, "_limit": 3000}) or {}
        evs = r.get("data") or []
    except Exception:
        evs = []
    for e in evs:
        if first_keys is None:
            first_keys = sorted(e.keys())
        g = e.get("srcipGeo") or e.get("src_ip_geo") or {}
        if not isinstance(g, dict) or not g:
            continue
        blocked = str(e.get("inner_alert_action") or e.get("action") or "").lower() in ("blocked", "drop", "reject")
        ts = int(n(e.get("timestamp") or e.get("time")))
        if ts and ts < 10 ** 12:
            ts *= 1000
        lat, lon = g.get("latitude"), g.get("longitude")
        k = (g.get("country_code") or "?", g.get("city") or "", round(n(lat), 1) if lat is not None else None, round(n(lon), 1) if lon is not None else None)
        a = geo.setdefault(k, {"country": g.get("country_code"), "countryName": g.get("country_name"), "city": g.get("city") or None,
                               "lat": k[2], "lon": k[3], "count": 0, "blocked": 0, "d7": 0, "cats": {}, "last": 0})
        a["count"] += 1
        a["blocked"] += 1 if blocked else 0
        if ts and ts > (now - 7 * 86400) * 1000:
            a["d7"] += 1
        if ts and ts > (now - 86400) * 1000:
            a["d1"] = a.get("d1", 0) + 1
        c = e.get("inner_alert_category") or e.get("catname") or e.get("category") or "Other"
        a["cats"][c] = a["cats"].get(c, 0) + 1
        a["last"] = max(a["last"], ts or 0)
    pts = sorted(geo.values(), key=lambda x: -x["count"])[:150]
    for a in pts:
        a["cats"] = dict(sorted(a["cats"].items(), key=lambda x: -x[1])[:4])
    out["threatGeo"] = {"days": 30, "events": len(evs), "points": pts, "fields": first_keys}

    # protection settings: ad blocking, DNS filtering, honeypot (on/off only)
    try:
        rows = (call(base + "/api/s/%s/rest/setting" % site, key) or {}).get("data") or []
        ips = next((r for r in rows if r.get("key") == "ips"), {}) or {}
        out["protection"] = {"adBlocking": bool(ips.get("ad_blocking_enabled")), "dnsFiltering": bool(ips.get("dns_filtering")),
                             "honeypot": bool(ips.get("honeypot_enabled")), "categories": len(ips.get("enabled_categories") or []),
                             "ipsMode": str(ips.get("ips_mode") or "")[:20] or None}
    except Exception:
        pass
    # Network 9+: ad blocking lives in Content Filter policies (Settings > CyberSecure > Content Filter)
    try:
        cf = call(base + "/v2/api/site/%s/content-filtering" % site, key)
        pols = cf if isinstance(cf, list) else ((cf or {}).get("data") or [])
        def on(pol, pat):
            return any(re.search(pat, str(k), re.I) and v is True for k, v in pol.items())
        live = [x for x in pols if isinstance(x, dict) and x.get("enabled", True) is not False]
        prot = out.setdefault("protection", {})
        prot["filterPolicies"] = len(live)
        if any(on(x, r"ad.?block") for x in live):
            prot["adBlocking"] = True
        if any(on(x, r"safe.?search") for x in live):
            prot["safeSearch"] = True
        prot["policyKeys"] = sorted({str(k) for x in live for k in x.keys() if not re.search(r"mac|ip|id$|_id|client|device|network", str(k), re.I)})[:40]
        cats = sorted({str(c)[:40] for x in live for c in (x.get("categories") or []) if isinstance(c, (str, int))})
        prot["filterCategories"] = cats[:40]
        if any(re.search(r"ad(vert|s\b|_?block)", c, re.I) for c in cats):
            prot["adBlocking"] = True
    except Exception:
        pass
    # ad blocking may also be a per-network setting
    try:
        nets = (call(base + "/api/s/%s/rest/networkconf" % site, key) or {}).get("data") or []
        hits = [k for nw in nets for k, v in nw.items() if re.search(r"ad.?block", str(k), re.I) and v is True]
        prot = out.setdefault("protection", {})
        prot["networkAdKeys"] = sorted({k for nw in nets for k in nw.keys() if re.search(r"ad.?block|content.?filter|dns.?filter", str(k), re.I)})[:20]
        if hits:
            prot["adBlocking"] = True
    except Exception:
        pass

    # Wi-Fi connections: how often devices join first time
    conn = (dash.get("wifi_connectivity") or {}).get("radio_connectivity") or []
    allr = next((c for c in conn if c.get("radio_filter") in ("all", "ALL")), None)
    att = [c.get("attempts") or {} for c in ([allr] if allr else conn)]
    tot = sum(n(a.get("total_attempts")) for a in att)
    if tot:
        sr = sum(n(a.get("success_ratio")) * n(a.get("total_attempts")) for a in att) / tot
        def stage(k):
            v = sum(n(a.get(k)) * n(a.get("total_attempts")) for a in att) / tot
            return round(v if v > 1 else v * 100, 1)
        out["connect"] = {"successPct": round(sr if sr > 1 else sr * 100, 1), "joinPct": stage("association_ratio"),
                          "passwordPct": stage("authentication_ratio"), "addressPct": stage("dhcp_ratio"), "dnsPct": stage("dns_ratio"),
                          "failed": int(sum(n(a.get("failed_client_connections")) for a in att)), "attempts": int(tot)}

    # interference and chatter per band, from the console's own 24-hour summary
    bands = {}
    for b, v in ((dash.get("radio_activity") or {}).get("activity_by_radio") or {}).items():
        sm = v.get("summary") or {}
        bands[BANDS.get(b, b)] = {"interference": round(n(sm.get("avg_interf_cu_pct")), 1), "busy": round(n(sm.get("avg_total_cu_pct")), 1),
                                  "broadcastPct": round(n(sm.get("mcast_bcast_total_pct")), 1)}
    out["bands"] = bands
    # Neighbouring networks. stat/rogueap returns one row per radio (BSSID) per access point that heard it, over 24 hours,
    # so a single neighbour's router (several BSSIDs, heard by several of our APs) and every passing car hotspot add rows.
    # Count each distinct network once (by name; hidden ones by BSSID), and how many are strong enough to matter (>= -80 dBm).
    seen = {}
    for r in rogue:
        k = BANDS.get(r.get("band"), r.get("band") or "?")
        name = (r.get("essid") or "").strip()
        ident = ("n:" + name) if name else ("b:" + str(r.get("bssid") or ""))
        sig = r.get("signal")
        if sig is None and r.get("rssi") is not None:
            sig = n(r.get("rssi")) - 95
        sig = n(sig) if sig is not None else -100
        nk = (k, ident)  # not "key": that is the API key, and reusing the name broke every later request (fixed 15 Dec 2026)
        seen[nk] = max(seen.get(nk, -200), sig)
    nb = {}
    for (k, ident), sig in seen.items():
        nb[k] = nb.get(k, 0) + 1
        if sig >= -80:
            nb[k + " strong"] = nb.get(k + " strong", 0) + 1
    nb["sightings"] = len(rogue)
    out["neighbours"] = nb

    # internet: speed tests and outage history
    st = [x for x in (dash.get("speed_test") or {}).get("data") or [] if x.get("download_mbps")]
    if st:
        x = st[0]
        cap = x.get("wan_provider_capabilities") or {}
        out["speedTest"] = {"down": x.get("download_mbps"), "up": x.get("upload_mbps"), "latency": x.get("latency_ms"),
                            "planDown": round(n(cap.get("download_kilobits_per_second")) / 1000) or None,
                            "planUp": round(n(cap.get("upload_kilobits_per_second")) / 1000) or None}
    wh = ((dash.get("wan_history") or {}).get("wan_history_details") or [{}])[0]
    hh = sorted(wh.get("health_history") or [], key=lambda h: n(h.get("timestamp")))

    def episodes(flag):
        c, prev = 0, False
        for h in hh:
            v = bool(h.get(flag))
            if v and not prev:
                c += 1
            prev = v
        return c
    fo_ep, fo_min, prev, last_t = 0, 0.0, False, None
    for h in hh:
        t = n(h.get("timestamp"))
        v = bool(h.get("failover_wan_active"))
        if v and not prev:
            fo_ep += 1
        if v and last_t is not None:
            fo_min += (t - last_t) / (60000 if t > 1e12 else 60)
        prev, last_t = v, t
    wans = (dash.get("wan") or {}).get("wan_details") or []
    out["wan"] = {"uptimePct": round(n(wh.get("uptime")), 2) if wh.get("uptime") is not None else None,
                  "outages": episodes("wan_downtime"), "lossEpisodes": episodes("packet_loss"), "slowEpisodes": episodes("high_latency"),
                  "failover": any(h.get("failover_wan_active") for h in hh), "isp": wh.get("isp_name"),
                  "wanCount": len(wans), "failoverEpisodes": fo_ep, "failoverMin": round(fo_min)}
    wd = ((dash.get("wan") or {}).get("wan_details") or [{}])[0]
    out["wan"]["monthGB"] = round(n((wd.get("stats") or {}).get("monthly_bytes")) / 1e9, 1) or None

    # threat protection
    cs = dash.get("cybersecure") or {}
    # an empty answer means UniFi didn't say (25 Dec 2026: LAM and Ashwell read as "off" once): None, never False
    out["security"] = {"ipsOn": bool(cs.get("ips_enabled")) if "ips_enabled" in cs else None, "threats": int(n(cs.get("threats"))), "signatures": int(n(cs.get("signatures"))),
                       "subscription": bool(cs.get("has_subscription"))}
    out["updatesWaiting"] = int(n(dash.get("upgradable_device_count")))

    # charts: 1 day from today's dashboard, 1 week and 1 month from longer dashboard windows
    def series(db, maxpts=180):
        wa = (db.get("wan_activity") or {}).get("total_activity") or {}
        pts = {}
        for h in wa.get("history") or []:
            t = int(n(h.get("timestamp")))
            if t:
                pts[t] = {"lat": h.get("avg_latency_ms"), "loss": h.get("avg_packet_loss_pct"), "dev": h.get("client_count"),
                          "down": mbps(h.get("avg_rx_rate_bps")) if h.get("avg_rx_rate_bps") is not None else None}
        # two internet lines: show the main line's response time, not an average of both (each line is in "lines")
        grp2 = (db.get("wan_activity") or {}).get("activity_by_network_group") or {}
        used = [g for g, v in grp2.items() if n((v.get("summary") or {}).get("rx_bytes")) > 0]
        if len(used) > 1 and "WAN" in used:
            for h in grp2["WAN"].get("history") or []:
                t = int(n(h.get("timestamp")))
                if t in pts and h.get("avg_latency_ms") is not None:
                    pts[t].update({"lat": h.get("avg_latency_ms"), "loss": h.get("avg_packet_loss_pct")})
        acc = {}
        for b, v in ((db.get("wifi_activity") or {}).get("by_radio_band") or {}).items():
            for h in v.get("history") or []:
                t, st, rt = int(n(h.get("timestamp"))), n(h.get("num_sta")), h.get("tx_retry_percentage")
                if t and rt is not None and st:
                    a = acc.setdefault(t, [0.0, 0.0])
                    a[0] += n(rt) * st
                    a[1] += st
        for t, (x, y) in acc.items():
            pts.setdefault(t, {})["retry"] = round(x / y, 1)
        down = {}
        for h in (((db.get("wan_history") or {}).get("wan_history_details") or [{}])[0]).get("health_history") or []:
            down[int(n(h.get("timestamp")))] = 1 if h.get("wan_downtime") else 0
        for t, v in down.items():
            pts.setdefault(t, {})["out"] = v
        ts = sorted(pts)
        if not ts:
            return None
        step = max(1, len(ts) // maxpts)
        rows = []
        for i in range(0, len(ts), step):  # average each bucket, keep any outage
            grp = [pts[t] for t in ts[i:i + step]]
            def avg(k):
                v = [n(g[k]) for g in grp if g.get(k) is not None]
                return round(sum(v) / len(v), 1) if v else None
            rows.append([ts[i] // 1000 if ts[i] > 1e12 else ts[i], avg("lat"), avg("loss"), avg("dev"), avg("retry"), avg("down"),
                         1 if any(g.get("out") for g in grp) else 0])
        return rows
    out["series"] = {"cols": ["t", "latency", "loss", "devices", "retry", "downMbps", "outage"], "1d": series(dash)}
    for key2, secs in (("1w", 7 * 86400), ("1m", 30 * 86400)):
        time.sleep(0.5)
        d = call(base + "/v2/api/site/%s/aggregated-dashboard?historySeconds=%d" % (site, secs), key)
        out["series"][key2] = series(d) if d else None

    # usage by type of app over 7 days (whole network, never per person)
    cats, total = {}, 0.0
    for a in traffic.get("total_usage_by_app") or []:
        b = n(a.get("total_bytes"))
        total += b
        c = CATS.get(int(n(a.get("category"), 255)), "Other")
        cats[c] = cats.get(c, 0) + b
    if total:
        top = sorted(cats.items(), key=lambda x: -x[1])
        out["usage"] = {"days": 7, "totalGB": round(total / 1e9, 1),
                        "byType": [{"type": k, "pct": round(100 * v / total, 1), "gb": round(v / 1e9, 1)} for k, v in top[:8]]}
    return out


# ---- cameras (UniFi Protect, through the same connector; added 8 Dec 2026) ----
def cameras(key, host_id, now_ms):
    """Camera health: online, recording, how many days of full-quality footage are kept, drive health and space.
    Camera names are equipment names (\"Front Gate\"), never people. Returns None when the console has no Protect."""
    b = call("%s/v1/connector/consoles/%s/proxy/protect/api/bootstrap" % (API, host_id), key)
    if not isinstance(b, dict):
        return None
    cams = [c for c in (b.get("cameras") or []) if c.get("isAdopted", True) and not c.get("isAdoptedByOther")]
    nvr = b.get("nvr") or {}
    st = nvr.get("storageStats") or {}
    si = ((nvr.get("systemInfo") or {}).get("storage")) or {}
    disks = si.get("devices") or []
    us = ((nvr.get("systemInfo") or {}).get("ustorage") or {}).get("disks") or []
    rows = []
    for c in cams:
        v = ((c.get("stats") or {}).get("video")) or {}
        rs = c.get("recordingSettings") or {}
        start = n(v.get("recordingStart")) or n(v.get("continuousStart"))
        end = n(v.get("recordingEnd")) or now_ms
        days = round((end - start) / 864e5, 1) if start else None
        rows.append({"name": c.get("name") or c.get("marketName") or "Camera", "model": c.get("marketName") or c.get("type"),
                     "online": c.get("state") == "CONNECTED" or bool(c.get("isConnected")),
                     "recording": bool(c.get("isRecording")), "mode": rs.get("mode"),
                     "days": days, "lastSeen": c.get("lastSeen"),
                     "wifi": bool(c.get("isWirelessUplinkEnabled")) and not (c.get("wiredConnectionState") or {}).get("phyRate"),
                     "signal": ((c.get("stats") or {}).get("wifiQuality")) if c.get("isWirelessUplinkEnabled") else None,
                     # Shaun's detail view (8 Dec 2026): how it's connected and what it records
                     "linkMbps": n((c.get("wiredConnectionState") or {}).get("phyRate")) or n(c.get("phyRate")) or None,
                     "via": (c.get("wifiConnectionState") or {}).get("apName"),
                     "resolution": c.get("currentResolution") or ("4K" if c.get("is4K") else "2K" if c.get("is2K") else None),
                     "bitrateKbps": round(n(((c.get("channels") or [{}])[0] or {}).get("bitrate")) / 1000) or None,
                     "fps": n(((c.get("channels") or [{}])[0] or {}).get("fps")) or None,
                     "gbPerDay": round(n(c.get("hqBytesPerDay")) / 1e9, 1) or None,
                     "usedGB": round(n(((c.get("stats") or {}).get("storage") or {}).get("used")) / 1e9) or None,
                     "upSince": c.get("upSince"), "lastMotion": c.get("lastMotion"),
                     "firmware": c.get("firmwareVersion"), "updating": bool(c.get("isDownloadingFW") or c.get("isUpdating")),
                     "isDark": bool(c.get("isDark"))})
    if not rows and not nvr:
        return None
    det = None
    try:
        # 8 Dec 2026: on trial in Shaun's app only (not copied to hubs) until checked against Protect's own Faces / plates pages.
        det = detections(key, host_id, now_ms, {c.get("id"): (c.get("name") or c.get("marketName") or "Camera") for c in cams},
                         [c for c in cams if {"face", "licensePlate"} & set(((c.get("smartDetectSettings") or {}).get("objectTypes")) or [])])
    except Exception:
        det = None
    healthy = [d for d in disks if str(d.get("healthy")).lower() in ("good", "true", "healthy", "ok")]
    bad = [d for d in us if str(d.get("healthy") or "").lower() not in ("", "good", "true", "healthy", "ok") or n(d.get("bad_sector")) > 0]
    days_kept = [r["days"] for r in rows if r.get("days") is not None and r.get("recording")]
    return {"total": len(rows), "online": sum(1 for r in rows if r["online"]), "recording": sum(1 for r in rows if r["recording"]),
            "daysKept": min(days_kept) if days_kept else None,
            "estHqDays": nvr.get("estimatedHqRetentionDays"), "estLqDays": nvr.get("estimatedLqRetentionDays"),
            "storageUsedPct": round(n(st.get("utilization")), 1) if st.get("utilization") is not None else None,
            "recycling": bool(si.get("isRecycling")) or n(st.get("utilization")) >= 95,
            "disks": len(disks) or len(us), "disksOk": len(healthy) if disks else max(0, len(us) - len(bad)),
            "diskProblem": bool(bad) or (bool(disks) and len(healthy) < len(disks)),
            "driveState": nvr.get("hardDriveState"), "raid": si.get("type"),
            "motionOnly": bool(nvr.get("isRecordingMotionOnly")), "recordingDisabled": bool(nvr.get("isRecordingDisabled")),
            "recorder": nvr.get("marketName") or nvr.get("hostShortname") or nvr.get("hostType"),
            "sizeTB": round(n(si.get("size")) / 1e12, 1) or None, "usedTB": round(n(si.get("used")) / 1e12, 1) or None,
            "freeTB": round(n(si.get("available")) / 1e12, 2) if si.get("available") is not None else None,
            "writeMBs": round(n(st.get("recordingRate")) / 1e3, 1) if st.get("recordingRate") is not None else None,
            "cpuTemp": ((nvr.get("systemInfo") or {}).get("cpu") or {}).get("temperature"),
            "drives": [{"slot": d.get("slot"), "model": d.get("model"), "type": d.get("type"),
                        "sizeTB": round(n(d.get("size")) / 1e12, 1) or None, "rpm": d.get("rpm"),
                        "healthy": str(d.get("healthy") or "").lower() in ("good", "true", "healthy", "ok"),
                        "state": d.get("state"), "tempC": d.get("temperature"),
                        "hours": d.get("poweronhrs"), "badSectors": n(d.get("bad_sector")),
                        "action": d.get("action"), "progress": d.get("progress")} for d in us][:12],
            "cameras": rows[:24], "detections": det}


def detections(key, host_id, now_ms, names, detecting):
    """Faces and number plates per camera, today / last 7 days / last 30 days (Shaun, 8 and 10 Dec 2026).
    COUNTS ONLY: plate text, saved names and face ids are only compared in memory during this run, never written anywhere.
    Plates are counted three ways:
      plates    every different plate read;
      platesIn  plates read during a "Line crossing" detection on the same camera (Protect type smartDetectLine), i.e.
                vehicles that came onto the drive rather than passing by;
      visitors  platesIn minus plates the owners have saved with a name in Protect (their own and family cars).
    Faces: Protect gives most sightings their own id, so face counts are a trial for Shaun's app only. Faces from
    cameras in FACE_SKIP (the family's own areas) are left out of the whole-property total.
    Returns None when no camera has face or plate detection switched on."""
    if not detecting:
        return None
    FACE_SKIP = ("garage", "back garden")
    base = "%s/v1/connector/consoles/%s/proxy/protect/api/events" % (API, host_id)
    t0 = now_ms - 30 * 864e5
    lt = time.localtime(now_ms / 1000)
    today0 = (now_ms / 1000 - lt.tm_hour * 3600 - lt.tm_min * 60 - lt.tm_sec) * 1000
    spans = {"today": today0, "week": now_ms - 7 * 864e5, "month": t0}
    norm = lambda x: "".join(ch for ch in str(x or "").lower() if ch.isalnum())
    faces, reads, lines = [], [], {}
    end, pages, nline, nknown = now_ms, 0, 0, 0
    while pages < 25:
        ev = call("%s?start=%d&end=%d&limit=1000&orderDirection=DESC" % (base, t0, end), key)
        evs = ev if isinstance(ev, list) else ((ev or {}).get("data") or [])
        if not evs:
            break
        for e in evs:
            at = n(e.get("start"))
            cam = names.get(e.get("camera")) or "Camera"
            st = e.get("smartDetectTypes") or []
            is_line = e.get("type") == "smartDetectLine"
            if is_line and ("licensePlate" in st or "vehicle" in st):
                nline += 1
                lines.setdefault(cam, []).append((at - 30000, n(e.get("end")) or at) )
            for th in ((e.get("metadata") or {}).get("detectedThumbnails") or []):
                if not isinstance(th, dict):
                    continue
                if th.get("type") == "face":
                    gid = (th.get("group") or {}).get("id")
                    if gid:
                        faces.append((cam, at, hashlib.sha256(str(gid).encode()).digest()[:8]))
                elif th.get("type") in ("vehicle", "licensePlate") and th.get("name"):
                    plate = norm(th.get("name"))
                    mn = (th.get("group") or {}).get("matchedName") or (th.get("attributes") or {}).get("matchedName")
                    known = bool(mn) and norm(mn) != plate
                    nknown += 1 if known else 0
                    reads.append((cam, at, hashlib.sha256(plate.encode()).digest()[:8], known, is_line))
        pages += 1
        oldest = min(n(e.get("start")) for e in evs)
        if len(evs) < 1000 or oldest <= t0:
            break
        end = oldest - 1
        time.sleep(0.4)
    per, tot = {}, {}

    def add(cam, kind, at, h):
        for sp, since in spans.items():
            if at >= since:
                if cam:
                    per.setdefault(cam, {}).setdefault(kind, {}).setdefault(sp, set()).add(h)
                tot.setdefault(kind, {}).setdefault(sp, set()).add(h)
    for cam, at, h in faces:
        add(cam, "faces", at, h) if cam.lower() not in FACE_SKIP else add(None, "facesSkipped", at, h)
        if cam.lower() in FACE_SKIP:
            per.setdefault(cam, {}).setdefault("faces", {})
            for sp, since in spans.items():
                if at >= since:
                    per[cam]["faces"].setdefault(sp, set()).add(h)
    known_plates = {h for cam, at, h, k, il in reads if k}
    for cam, at, h, known, il in reads:
        add(cam, "plates", at, h)
        came_in = il or any(a <= at <= b + 30000 for a, b in lines.get(cam, []))
        if came_in:
            add(cam, "platesIn", at, h)
            if h not in known_plates:
                add(cam, "visitors", at, h)
    tot.pop("facesSkipped", None)
    cnt = lambda d: {k: {sp: len(s) for sp, s in v.items()} for k, v in d.items()}
    return {"cameras": [{"name": c, **cnt(v)} for c, v in sorted(per.items())],
            "total": cnt(tot), "detecting": sorted(names.get(c.get("id")) or "Camera" for c in detecting),
            "facesLeftOut": [c for c in sorted(per) if c.lower() in FACE_SKIP],
            "lineEvents": nline, "savedPlateReads": nknown, "pagesRead": pages}
