#!/usr/bin/env python3
"""Almond IT network collector (read-only).

Runs on Shaun's Mac at 6am, 2pm and 10pm. For each site listed in sites.json it reads
UniFi Site Manager (api.ui.com) and, where the console allows it, the Network
integration API through Site Manager's connector. It never changes anything on a network.

Where things go:
  Raw data   ~/Library/Application Support/AlmondIT/collector/   (stays on this Mac, kept 13 months)
  Summaries  <this folder>/out/monitor/<clientId>.json           (what Claude reads for the app)

Summaries hold network-level numbers only: no MAC or IP addresses and no names of
people's devices. Access point and switch names are kept because they are equipment.

The API key is read from the ALMOND_UNIFI_KEY environment variable (GitHub Actions secret) or,
on the Mac, from the Keychain (service "almond-it-unifi"). Never from a file.

  python3 almond_collector.py            normal run (what the schedule does)
  python3 almond_collector.py --list     show the consoles and sites the key can see
  python3 almond_collector.py --test     run now and print what was saved
  python3 almond_collector.py --catchup  run now only if the last scheduled run was missed (Mac off or asleep);
                                         the Mac checks this at login and every 30 minutes
  python3 almond_collector.py --requests run any "refresh now" requests waiting in requests/
                                         (started by the Mac as soon as a request file appears)
"""
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("ALMOND_OUT_DIR") or os.path.join(HERE, "out")
MON = os.path.join(OUT, "monitor")
REQ = os.path.join(HERE, "requests")
PRIV = os.environ.get("ALMOND_DATA_DIR") or os.path.expanduser("~/Library/Application Support/AlmondIT/collector")
API = "https://api.ui.com"
KEEP_RAW_DAYS = 400
VERSION = "1.2"


# ---------- small helpers ----------
def now_ms():
    return int(time.time() * 1000)


def log(msg):
    line = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "  " + msg
    print(line)
    try:
        with open(os.path.join(OUT, "collector.log"), "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def api_key():
    k = os.environ.get("ALMOND_UNIFI_KEY", "").strip()  # cloud runs: a GitHub Actions secret, never a file
    if k:
        return k
    try:
        return subprocess.check_output(
            ["security", "find-generic-password", "-s", "almond-it-unifi", "-a", "site-manager", "-w"],
            stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        log("No API key in the Keychain. Run install.sh first.")
        sys.exit(2)


class ApiError(Exception):
    pass


def get(path, key, params=None):
    """GET via the Mac's own curl (reliable certificates). The key goes in on stdin so it
    never shows in the process list."""
    url = path if path.startswith("http") else API + path
    if params:
        url += ("&" if "?" in url else "?") + "&".join("%s=%s" % (k, v) for k, v in params.items())
    cfg = 'url = "%s"\nheader = "X-API-KEY: %s"\nheader = "Accept: application/json"\n' % (url, key)
    p = subprocess.run(["curl", "-sS", "--max-time", "30", "-w", "\n%{http_code}", "-K", "-"],
                       input=cfg.encode(), capture_output=True)
    if p.returncode != 0:
        raise ApiError("network error: " + p.stderr.decode().strip()[:200])
    body, _, code = p.stdout.decode().rpartition("\n")
    if code == "429":
        time.sleep(5)
        return get(path, key, params)
    if not code.startswith("2"):
        raise ApiError("HTTP %s on %s: %s" % (code, path.split("?")[0], body[:200]))
    try:
        return json.loads(body)
    except ValueError:
        raise ApiError("not JSON from " + path)


def get_all(path, key):
    """Site Manager list endpoints page with nextToken."""
    out, token = [], None
    for _ in range(50):
        r = get(path, key, {"pageSize": 200, **({"nextToken": token} if token else {})})
        out += r.get("data") or []
        token = r.get("nextToken")
        if not token:
            break
    return out


def num(v, d=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return d


def load_json(p, default):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(p, obj, pretty=True):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2 if pretty else None, default=str)
    os.replace(tmp, p)


def shape(o, depth=0):
    """Keys and types only, no values: used to check what the API really returns."""
    if depth > 6:
        return "…"
    if isinstance(o, dict):
        return {k: shape(v, depth + 1) for k, v in o.items()}
    if isinstance(o, list):
        return [shape(o[0], depth + 1)] if o else []
    return type(o).__name__


def ts_ms(v):
    """Accept ISO strings, seconds or ms."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return int(v if v > 1e12 else v * 1000)
    try:
        return int(dt.datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return None


# ---------- collection ----------
def name_of_host(h):
    rs = h.get("reportedState") or {}
    return rs.get("name") or rs.get("hostname") or (h.get("userData") or {}).get("name") or ""


def pick_host(cfg, hosts, sites):
    """The console for this client. If several match (e.g. an old Cloud Key replaced by a gateway with the
    same name), prefer the one that is connected, then the most recently seen."""
    found = [h for h in hosts if match_site(cfg, h, next((s for s in sites if s.get("hostId") == h.get("id")), None))]
    if not found:
        return None
    found.sort(key=lambda h: (((h.get("reportedState") or {}).get("state") == "connected"), h.get("lastConnectionStateChange") or ""), reverse=True)
    return found[0]


def match_site(cfg, host, site):
    m = cfg["match"].lower()
    names = [name_of_host(host), ((site or {}).get("meta") or {}).get("desc", ""),
             ((site or {}).get("meta") or {}).get("name", "")]
    if cfg.get("hostId") and cfg["hostId"] == host.get("id"):
        return True
    return any(m in (n or "").lower() for n in names)


def deep_stats(key, host_id, site_name_hint):
    """Per access point devices and resends, via Site Manager's connector to the console's
    Network integration API. Optional: older firmware or a console offline just skips it."""
    bases = ["%s/v1/connector/consoles/%s/proxy/network/integration/v1" % (API, host_id),
             "%s/v1/connector/consoles/%s/network/integration/v1" % (API, host_id)]
    last = None
    for base in bases:
        try:
            sites = get(base + "/sites", key, {"limit": 50}).get("data") or []
        except ApiError as e:
            last = e
            continue
        if not sites:
            return None, "no sites on console"
        s = sites[0]
        if len(sites) > 1 and site_name_hint:
            s = next((x for x in sites if site_name_hint.lower() in (x.get("name") or "").lower()), sites[0])
        sid = s.get("id")
        devs, off = [], 0
        while True:
            r = get("%s/sites/%s/devices" % (base, sid), key, {"limit": 200, "offset": off})
            devs += r.get("data") or []
            off += len(r.get("data") or [])
            if not r.get("data") or off >= num(r.get("totalCount"), off):
                break
        clients, off = [], 0
        while True:
            r = get("%s/sites/%s/clients" % (base, sid), key, {"limit": 200, "offset": off})
            batch = r.get("data") or []
            # keep only what we need: never names, MAC or IP addresses of people's devices
            clients += [{"type": c.get("type"), "up": c.get("uplinkDeviceId")} for c in batch]
            off += len(batch)
            if not batch or off >= num(r.get("totalCount"), off):
                break
        stats = {}
        for d in devs:
            try:
                stats[d.get("id")] = get("%s/sites/%s/devices/%s/statistics/latest" % (base, sid, d.get("id")), key)
                time.sleep(0.4)  # stay well under 100 requests a minute
            except ApiError:
                pass
        return {"devices": [{"id": d.get("id"), "name": d.get("name"), "model": d.get("model"),
                             "state": d.get("state"), "features": d.get("features")} for d in devs],
                "clients": clients, "stats": stats}, None
    return None, str(last)


def collect(key, only=None, ids=None):
    sites_cfg = load_json(os.path.join(HERE, "sites.json"), [])
    skip = {x.strip() for x in os.environ.get("ALMOND_SKIP", "").split(",") if x.strip()}
    if skip:  # e.g. clients whose data must stay in the UK (LAM): Mac only
        sites_cfg = [c for c in sites_cfg if c["clientId"] not in skip]
    if ids:
        sites_cfg = [c for c in sites_cfg if c["clientId"] in ids]
    if only:
        sites_cfg = [c for c in sites_cfg if only.lower() in (c["client"] + c["match"]).lower()]
    if not sites_cfg:
        log("No sites to check (sites.json).")
        return []
    hosts = get_all("/v1/hosts", key)
    sites = get_all("/v1/sites", key)
    devgroups = get_all("/v1/devices", key)
    try:
        isp5 = get("/v1/isp-metrics/5m", key, {"duration": "24h"}).get("data") or []
    except ApiError as e:
        log("Internet metrics (5 min) unavailable: %s" % e)
        isp5 = []
    stamp = dt.datetime.now()
    results = []
    for cfg in sites_cfg:
        host = pick_host(cfg, hosts, sites)
        if not host:
            log("%s: not found in Site Manager (looked for '%s'). Run --list to see names." % (cfg["client"], cfg["match"]))
            continue
        hid = host.get("id")
        site = next((s for s in sites if s.get("hostId") == hid), {}) or {}
        devs = next((g.get("devices") or [] for g in devgroups if g.get("hostId") == hid), [])
        isp = [m for m in isp5 if m.get("hostId") == hid or m.get("siteId") == site.get("siteId")]
        deep, why = (None, "console offline")
        if (host.get("reportedState") or {}).get("state", "connected") != "disconnected":
            try:
                deep, why = deep_stats(key, hid, (site.get("meta") or {}).get("desc"))
            except ApiError as e:
                deep, why = None, str(e)
        if deep is None:
            log("%s: per access point detail skipped (%s)" % (cfg["client"], why))
        deep2 = None
        try:
            import almond_deep
            deep2 = almond_deep.collect(key, hid)
            try:  # blocked connections for the threat map (23 Dec 2026). None = couldn't be read, never shown as "none blocked"
                import almond_flows
                sec2 = (deep2 or {}).get("security")
                ipsp = os.path.join(PRIV, "flows", "ips-%s.json" % cfg["clientId"])
                if sec2 is not None and sec2.get("ipsOn") is None:  # UniFi didn't say: keep the last answer from the past 2 days
                    last = load_json(ipsp, {})
                    if now_ms() - int(last.get("at") or 0) < 2 * 86400000:
                        sec2["ipsOn"] = last.get("on")
                        log("%s: threat protection status not returned, kept the last reading" % cfg["client"])
                elif sec2 is not None:
                    os.makedirs(os.path.dirname(ipsp), exist_ok=True)
                    save_json(ipsp, {"on": bool(sec2.get("ipsOn")), "at": now_ms()})
                fl = almond_flows.collect(key, hid, cfg["clientId"], PRIV, prot=(deep2 or {}).get("protection")) if sec2 and sec2.get("ipsOn") else None
            except Exception as e:
                fl = None
                log("%s: blocked connections not read (%s)" % (cfg["client"], str(e)[:120]))
            if deep2:
                deep2["threatGeo"] = fl
                deep2["threats7d"] = dict(deep2.get("threats7d") or {}, count=fl["totals"]["7"], known=fl["kinds"]["7"].get("Known attacks", 0)) if fl else None
            try:
                import almond_probe2
                almond_probe2.run(key, hid, None, cfg["client"], OUT)
            except Exception as e:
                log("probe: %s" % str(e)[:120])
            try:
                import almond_probe4
                ns = ((deep2 or {}).get("usage") or {}).get("networkServices") or []
                want = [tuple(x["name"].split("(")[1].rstrip(")").split(".")) for x in ns if x["name"].startswith("Unnamed (")]
                almond_probe4.run(key, hid, cfg["client"], OUT, want)
            except Exception as e:
                log("probe4: %s" % str(e)[:120])
            try:
                import almond_wan
                almond_wan.probe(key, hid, cfg["clientId"], OUT)
                deep2["lines"] = almond_wan.collect(key, hid)
            except Exception as e:
                log("%s: internet lines not read (%s)" % (cfg["client"], str(e)[:120]))
            try:
                import almond_probe5
                almond_probe5.run(key, hid, cfg["client"], OUT)
            except Exception as e:
                log("probe5: %s" % str(e)[:120])
            try:
                import almond_probe3
                almond_probe3.run(key, hid, cfg["client"], OUT)
            except Exception as e:
                log("probe3: %s" % str(e)[:120])
            mark = os.path.join(HERE, "probe6-%s.on" % cfg["clientId"])  # one-off: what content filtering and IPS record (28 Dec 2026)
            if os.path.exists(mark):
                try:
                    import almond_probe6
                    almond_probe6.run(key, hid, cfg["client"], OUT)
                    log("%s: content filter probe saved" % cfg["client"])
                except Exception as e:
                    log("probe6: %s" % str(e)[:120])
                try:
                    os.remove(mark)
                except OSError:
                    pass
            try:
                deep2["cameras"] = almond_deep.cameras(key, hid, now_ms())
            except Exception as e:
                log("%s: cameras not read (%s)" % (cfg["client"], str(e)[:80]))
            if not deep2.get("ok"):
                log("%s: extra detail (experience, interference, threats, usage) not available" % cfg["client"])
        except Exception as e:
            log("%s: extra detail failed (%s)" % (cfg["client"], e))
        raw = {"collectedAt": now_ms(), "collector": VERSION, "client": cfg, "host": host, "site": site,
               "devices": devs, "isp5m": isp, "deep": deep, "deep2": deep2}
        # raw copy stays on this Mac only (cloud runs never keep raw data)
        if os.environ.get("ALMOND_NO_RAW"):
            results.append(raw)
            continue
        rp = os.path.join(PRIV, "raw", cfg["clientId"], stamp.strftime("%Y-%m-%d"), stamp.strftime("%H%M") + ".json.gz")
        os.makedirs(os.path.dirname(rp), exist_ok=True)
        with gzip.open(rp, "wt") as f:
            json.dump(raw, f, default=str)
        results.append(raw)
    return results


# ---------- summarising ----------
def is_online(d):
    st = str(d.get("status") or d.get("state") or "").lower()
    return st in ("online", "connected", "1")


def kind(d):
    pl = str(d.get("productLine") or "").lower()
    m = str(d.get("model") or d.get("shortname") or "").upper()
    if d.get("isConsole") or m.startswith(("UDM", "UDR", "UXG", "UCG", "USG", "UDW", "UX")):
        return "gateway"
    if m.startswith(("U6", "U7", "UAP", "UAL", "UAC", "UAP", "UK-", "UKU", "UWB", "UMA", "E7")) or "ap" == pl:
        return "ap"
    if m.startswith(("USW", "US-", "US8", "US16", "US24", "US48", "USM")):
        return "switch"
    return "other"


def _struggle(d2, cfg):
    """Devices having to resend. Names are kept for Shaun's own app, except for clients whose
    data must not leave this Mac in identifiable form (anon in sites.json, or listed in anon.json)."""
    st = (d2 or {}).get("struggling") if (d2 or {}).get("ok") else None
    if not st or st.get("error"):
        return st
    anon = os.environ.get("ALMOND_ANON_ALL") or cfg.get("anon") or cfg.get("clientId") in load_json(os.path.join(HERE, "anon.json"), [])
    if anon:
        import almond_deep
        seen = {}
        for r in st.get("devices") or []:
            lab = almond_deep.LABEL.get(r.get("kind"), "Device")
            seen[lab] = seen.get(lab, 0) + 1
            r["name"] = "%s %d" % (lab, seen[lab])
        st["anon"] = True
    return st


def _devlists(d2, cfg):
    """Biggest users and devices having trouble (almond_devices), with type labels only where names must not be kept."""
    dv = (d2 or {}).get("devices7d") if (d2 or {}).get("ok") else None
    if dv and not dv.get("error") and (os.environ.get("ALMOND_ANON_ALL") or cfg.get("anon") or cfg.get("clientId") in load_json(os.path.join(HERE, "anon.json"), [])):
        import almond_deep
        import almond_devices
        return almond_devices.anonymise(dv, almond_deep.LABEL)
    return dv


def _fmt_t(ms):
    return dt.datetime.fromtimestamp(ms / 1000).strftime("%a %-d %b, %H:%M")


def power_events(managed, state, t, d2, alert):
    """Restarts of several pieces of equipment at the same moment, over 30 days. All of it at once (router included)
    almost always means a power cut; part of it (say the outbuilding) means power was lost there. Software updates
    also restart equipment, so restarts close to an update are labelled as updates instead. Added 8 Dec 2026."""
    log_ = state.setdefault("bootLog", {})
    upd = state.setdefault("updLog", [])
    since = state.setdefault("updSince", t)   # before this, software updates weren't being recorded
    for x in (d2.get("updates24h") or []):
        x = int(x) * (1000 if x < 1e12 else 1)
        if x and x not in upd:
            upd.append(x)
    for e in (d2.get("deviceAlerts") or []):
        if e.get("key") in ("DEVICE_UPGRADED", "FIRMWARE_UPDATED_V2") and e.get("t") and e["t"] not in upd:
            upd.append(e["t"])
    cut = t - 40 * 864e5
    state["updLog"] = sorted(x for x in upd if x > cut)[-300:]
    info = {}
    for d in managed:
        did = d.get("id") or d.get("mac")
        boot = ts_ms(d.get("startupTime"))
        info[did] = (d.get("name") or d.get("model") or "Device", kind(d))
        if not boot:
            continue
        L = log_.setdefault(did, [])
        if not any(abs(boot - b0) < 120000 for b0 in L):
            L.append(boot)
        log_[did] = sorted(b0 for b0 in L if b0 > cut)[-20:]
    boots = sorted((b0, did) for did, L in log_.items() if did in info for b0 in L if b0 > t - 30 * 864e5)
    clusters, cur = [], []
    for b0, did in boots:
        if cur and b0 - cur[0][0] > 15 * 60000:
            clusters.append(cur)
            cur = []
        cur.append((b0, did))
    if cur:
        clusters.append(cur)
    total = len(info) or 1
    events = []
    for c in clusters:
        ids = list(dict.fromkeys(did for _, did in c))
        kinds = [info[i][1] for i in ids]
        start = c[0][0]
        if "gateway" in kinds and len(ids) >= 0.6 * total:
            scope = "all"
        elif "switch" in kinds and len(ids) >= 2:
            scope = "part"   # a switch and what hangs off it (an outbuilding, a cabinet) lost power together
        else:
            continue
        cause = "update" if any(start - 45 * 60000 <= u <= start + 15 * 60000 for u in state["updLog"]) else ("power" if start > since - 864e5 else "unknown")
        mins = None
        unreach = [e["t"] for e in (d2.get("deviceAlerts") or []) if "UNREACHABLE" in str(e.get("key")) and start - 6 * 3600e3 <= e["t"] <= start]
        if unreach:
            mins = round((start - min(unreach)) / 60000)
        events.append({"at": start, "scope": scope, "cause": cause, "devices": len(ids), "total": total,
                       "names": [info[i][0] for i in ids][:8], "minutes": mins})
    seen = state.setdefault("powerSeen", [])
    for ev in events:
        if ev["cause"] == "power" and not any(abs(ev["at"] - s) < 30 * 60000 for s in seen):
            if t - ev["at"] < 2 * 3600e3:   # only alert for fresh ones; older ones were before monitoring noticed
                alert("warn", ("Power cut or full restart: everything restarted at %s" if ev["scope"] == "all" else "Part of the network restarted at %s (%s): possibly a power cut there")
                      % ((_fmt_t(ev["at"]),) if ev["scope"] == "all" else (_fmt_t(ev["at"]), ", ".join(ev["names"][:3]))))
            seen.append(ev["at"])
    state["powerSeen"] = [s for s in seen if s > cut][-100:]
    return {"days": 30, "events": sorted(events, key=lambda e: -e["at"])[:20]}


def camera_summary(c, alert):
    if not c or not c.get("total"):
        return None
    off = [x["name"] for x in c.get("cameras") or [] if not x.get("online")]
    notrec = [x["name"] for x in c.get("cameras") or [] if x.get("online") and not x.get("recording")]
    if off:
        alert("warn", "Camera offline: %s" % ", ".join(off[:4]))
    if notrec:
        alert("warn", "Camera not recording: %s" % ", ".join(notrec[:4]))
    if c.get("diskProblem"):
        alert("down", "A camera recording drive is reporting a problem")
    return c


def failover_summary(d2, state, t):
    w = d2.get("wan") or {}
    if not d2.get("ok"):
        return None
    day = dt.datetime.fromtimestamp(t / 1000).strftime("%Y-%m-%d")
    log_ = [x for x in state.get("failLog", []) if x.get("d") != day]
    prev = next((x for x in state.get("failLog", []) if x.get("d") == day), {})
    log_.append({"d": day, "episodes": max(int(num(w.get("failoverEpisodes"))), int(num(prev.get("episodes")))),
                 "minutes": max(int(num(w.get("failoverMin"))), int(num(prev.get("minutes"))))})
    state["failLog"] = sorted(log_, key=lambda x: x["d"])[-31:]
    return {"hasBackup": int(num(w.get("wanCount"))) > 1, "active": bool(w.get("failover")),
            "days": [x for x in state["failLog"] if x["episodes"] or x["minutes"]]}


def summarise(raw):
    cfg, host, site, devs = raw["client"], raw["host"], raw["site"], raw["devices"]
    cid = cfg["clientId"]
    statep = os.path.join(PRIV, "state", cid + ".json")
    state = load_json(statep, {"boots": {}, "offline": {}, "updates": {}, "metricTimes": [], "alerts": [], "history": []})
    t = raw["collectedAt"]
    alerts = []

    def alert(level, text):
        alerts.append({"at": t, "level": level, "text": text})

    # devices
    managed = [d for d in devs if d.get("isManaged", True) is not False]
    online = [d for d in managed if is_online(d)]
    offline = [d for d in managed if not is_online(d)]
    updates = [d for d in managed if d.get("updateAvailable") or str(d.get("firmwareStatus", "")).lower() in ("updateavailable", "update_available")]
    gw = [d for d in managed if kind(d) == "gateway"]
    # devices that were in the system before but have disappeared from it (removed, forgotten or reset)
    known = state.setdefault("known", {})
    # 28 Dec 2026: LAM's memory still held Garland Farms' devices from the wrong trial reading on 22 Dec (seen 1797948147859)
    # and the retired Cloud Key "Greenwood". Drop them once; anything really there is learned again below.
    if cid == "mwgyb2mi98d0jq" and not state.get("garlandCleared"):
        bad = {"Greenwood", "Garland Farms - Cloud Gateway Ultra", "Game Room In-Wall AP", "Kitchen AP", "Loft AP", "Office AP", "Lounge AP"}
        gone = [k for k, v in known.items() if v.get("seen") == 1797948147859 or v.get("name") in bad]
        for box in ("known", "goneAlerted", "boots", "offline", "updates"):
            for k in gone:
                (state.get(box) or {}).pop(k, None)
        state["garlandCleared"] = t
        log("Greenwood: cleared %d devices that belonged to Garland Farms or the old Cloud Key" % len(gone))
    present = set()
    for d in managed:
        did = d.get("id") or d.get("mac")
        present.add(did)
        known[did] = {"name": d.get("name") or d.get("model") or "A device", "seen": t}
    missing = [k for k, v in known.items() if k not in present and t - v.get("seen", t) < 30 * 86400000]
    for k in list(known):
        if k not in present and t - known[k].get("seen", t) >= 30 * 86400000:
            del known[k]
    missing_names = [known[k]["name"] for k in missing]
    gone_before = state.setdefault("goneAlerted", {})
    for k in missing:
        if not gone_before.get(k):
            alert("warn", "%s has disappeared from the system (removed, reset or forgotten?)" % known[k]["name"])
            gone_before[k] = True
    for k in list(gone_before):
        if k in present:
            del gone_before[k]
    for d in managed:
        did, nm = d.get("id") or d.get("mac"), d.get("name") or d.get("model") or "A device"
        was_off = state["offline"].get(did)
        if not is_online(d) and not was_off:
            alert("down" if kind(d) in ("gateway", "switch") else "warn", "%s went offline" % nm)
        if is_online(d) and was_off:
            alert("ok", "%s is back online" % nm)
        state["offline"][did] = not is_online(d)
        boot = ts_ms(d.get("startupTime"))
        prev = state["boots"].get(did)
        if boot and prev and boot - prev > 60000 and is_online(d):
            alert("warn", "%s restarted since the last check" % nm)
        if boot:
            state["boots"][did] = boot
        up = bool(d in updates)
        if up and not state["updates"].get(did):
            alert("info", "Update available for %s" % nm)
        state["updates"][did] = up

    power = power_events(managed, state, t, raw.get("deep2") or {}, alert)

    counts = ((site.get("statistics") or {}).get("counts") or {})
    pct = ((site.get("statistics") or {}).get("percentages") or {})
    wifi_clients = int(num(counts.get("wifiClient")))
    wired_clients = int(num(counts.get("wiredClient")))

    # internet (5-minute readings, kept by UniFi for about a day: we save every new one)
    periods = []
    for m in raw["isp5m"]:
        for p in m.get("periods") or []:
            w = ((p.get("data") or {}).get("wan") or {})
            at = ts_ms(p.get("metricTime"))
            if at:
                periods.append((at, w))
    seen = set(state.get("metricTimes") or [])
    fresh = [(a, w) for a, w in periods if a not in seen]
    if fresh:
        mp = os.path.join(PRIV, "metrics", cid + ".jsonl")
        os.makedirs(os.path.dirname(mp), exist_ok=True)
        with open(mp, "a") as f:
            for a, w in sorted(fresh, key=lambda x: x[0]):
                f.write(json.dumps({"t": a, **w}) + "\n")
    state["metricTimes"] = sorted(seen | {a for a, _ in periods})[-600:]
    internet = None
    last24 = [w for a, w in periods if t - a < 24 * 3600e3]
    if last24 or gw:
        lat = [num(w.get("avgLatency")) for w in last24 if w.get("avgLatency") is not None]
        loss = [num(w.get("packetLoss")) for w in last24 if w.get("packetLoss") is not None]
        down = [num(w.get("download_kbps")) / 1000 for w in last24 if w.get("download_kbps") is not None]
        upl = [num(w.get("upload_kbps")) / 1000 for w in last24 if w.get("upload_kbps") is not None]
        downtime = sum(num(w.get("downtime")) for w in last24)
        upt = [num(w.get("uptime")) for w in last24 if w.get("uptime") is not None]
        internet = {"down": round(max(down), 1) if down and max(down) > 0 else None, "up": round(max(upl), 1) if upl and max(upl) > 0 else None,
                    "latency": round(sum(lat) / len(lat), 1) if lat else None,
                    "latencyMax": round(max(num(w.get("maxLatency")) for w in last24), 1) if last24 else None,
                    "loss": round(sum(loss) / len(loss), 2) if loss else None,
                    "downtimeMin": round(downtime / 60, 1) if downtime > 59 else round(downtime, 1) if downtime else 0,
                    "uptime": round(sum(upt) / len(upt), 2) if upt and max(upt) <= 100 else (num(pct.get("wanUptime")) or None),
                    "isp": next((w.get("ispName") for w in last24 if w.get("ispName")), None),
                    "readings": len(last24), "basis": "peak measured use in the last 24 hours"}
        new_down = [w for a, w in fresh if num(w.get("downtime")) > 0]
        if new_down:
            alert("down", "Internet dropped %d time%s since the last check" % (len(new_down), "" if len(new_down) == 1 else "s"))
        if internet["loss"] and internet["loss"] > 1:
            alert("warn", "Internet packet loss averaging %.1f%% over 24 hours" % internet["loss"])

    # per access point detail
    aps, weak = [], None
    deep = raw.get("deep")
    if deep:
        per = {}
        for c in deep["clients"]:
            if str(c.get("type")).upper() == "WIRELESS":
                per[c.get("up")] = per.get(c.get("up"), 0) + 1
        for d in deep["devices"]:
            feats = d.get("features") or []
            if "accessPoint" not in feats and kind({"model": d.get("model")}) != "ap":
                continue
            st = deep["stats"].get(d.get("id")) or {}
            radios = ((st.get("interfaces") or {}).get("radios") or [])
            rts = [num(r.get("txRetriesPct")) for r in radios if r.get("txRetriesPct") is not None]
            aps.append({"name": d.get("name") or d.get("model"), "clients": per.get(d.get("id"), 0),
                        "retry": round(max(rts), 1) if rts else None,
                        "uptimeH": round(num(st.get("uptimeSec")) / 3600, 1) if st.get("uptimeSec") is not None else None,
                        "online": str(d.get("state", "")).upper() == "ONLINE"})
        aps.sort(key=lambda a: -a["clients"])
        for a in aps:
            if a["retry"] is not None and a["retry"] >= 20:
                alert("info", "%s resending %.0f%% of Wi-Fi traffic" % (a["name"], a["retry"]))

    # richer detail from the console (all network-level numbers)
    d2 = raw.get("deep2") or {}
    extra = {}
    if d2.get("ok"):
        if d2.get("aps"):
            aps = d2["aps"]
            for a in aps:
                if a.get("online") and a.get("interference", 0) >= 30:
                    alert("info", "%s: %d%% of airtime lost to interference" % (a["name"], a["interference"]))
                if a.get("drops"):
                    alert("info", "%s: %d devices with dropped or repeated disconnections" % (a["name"], a["drops"]))
        live = [a for a in aps if a.get("experience") is not None and a.get("clients")]
        cl = sum(a["clients"] for a in live)
        extra["wifiExperience"] = round(sum(a["experience"] * a["clients"] for a in live) / cl) if cl else None
        weak = sum(a.get("weakClients") or 0 for a in aps) if aps else None
        w = d2.get("wan") or {}
        stt = d2.get("speedTest")
        if internet is None:
            internet = {}
        internet.update({"outages24h": w.get("outages"), "lossEpisodes24h": w.get("lossEpisodes"), "slowEpisodes24h": w.get("slowEpisodes"),
                         "monthGB": w.get("monthGB"), "speedTest": stt})
        if w.get("uptimePct") is not None:
            internet["uptime"] = w["uptimePct"]
        if stt:
            internet["down"], internet["up"] = stt.get("down"), stt.get("up")
            internet["basis"] = "latest speed test"
        if w.get("outages"):
            alert("warn", "Internet dropped %d time%s in the last 24 hours" % (w["outages"], "" if w["outages"] == 1 else "s"))
        sec = dict(d2.get("security") or {})
        sec["threats7d"] = d2.get("threats7d")
        sec["geo"] = d2.get("threatGeo")
        sec["protection"] = d2.get("protection")
        extra.update({"connect": d2.get("connect"), "bands": d2.get("bands"), "neighbours": d2.get("neighbours"),
                      "security": sec, "usage": d2.get("usage"), "wiredKit": d2.get("wired"), "events24h": d2.get("events24h"),
                      "doubleNat": d2.get("doubleNat")})
        if (d2.get("threats7d") or {}).get("known"):  # recognised attacks only: everyday probing isn't worth an alert
            alert("info", "Threat protection stopped a known attack in the last 7 days")
        for wk in d2.get("wired") or []:
            for sp in wk.get("slowPorts") or []:
                if sp.get("expected"):
                    continue  # the device on this port is 10/100 by design: 100 Mbps is its full speed
                if sp.get("device"):
                    alert("info", "%s %s: %s connected at only %d Mbps though it supports %s (cable fault?)" % (
                        wk["name"], sp["port"], sp["device"], sp["mbps"], ("%d Mbps" % sp["deviceMax"]) if sp.get("deviceMax") else "faster"))
                else:
                    alert("info", "%s %s connected at %d Mbps (a non-UniFi device: check whether it supports faster before calling it a fault)" % (wk["name"], sp["port"], sp["mbps"]))
            for ep in wk.get("errorPorts") or []:
                alert("info", "%s %s has cable errors (%.2f%% of packets)" % (wk["name"], ep["port"], ep["pct"]))
        for a in aps or []:
            if a.get("uplinkMbps") and a["uplinkMbps"] < 1000 and a.get("online"):
                if a.get("uplinkMax") and a["uplinkMbps"] >= a["uplinkMax"]:
                    if a.get("eol"):
                        alert("info", "%s is an older model (10/100 port, end of life): %d Mbps is its maximum" % (a["name"], a["uplinkMax"]))
                else:
                    alert("info", "%s is connected at only %d Mbps though it supports %s (cable fault?)" % (
                        a["name"], a["uplinkMbps"], ("%d Mbps" % a["uplinkMax"]) if a.get("uplinkMax") else "faster"))
        if d2.get("updatesWaiting"):
            updates = updates or [None] * d2["updatesWaiting"]

    # status
    gw_down = any(not is_online(d) for d in gw)
    status = "ok"
    why = []
    if offline:
        why.append("Offline: " + ", ".join(d.get("name") or d.get("model") or "a device" for d in offline))
    if missing_names:
        why.append("Missing from the system: " + ", ".join(missing_names))
    if updates:
        nmu = [d.get("name") or d.get("model") for d in updates if isinstance(d, dict)]
        why.append("Update waiting" + (" for " + ", ".join(nmu) if nmu else " for %d device%s" % (len(updates), "" if len(updates) == 1 else "s")))
    if internet and (internet.get("loss") or 0) > 1:
        why.append("Internet losing %.1f%% of traffic" % internet["loss"])
    if internet and (internet.get("latency") or 0) > 60:
        why.append("Internet slow to respond (%d ms)" % internet["latency"])
    if internet and (internet.get("downtimeMin") or 0) >= 10:
        why.append("Internet down for %d minutes" % internet["downtimeMin"])
    if missing_names and status == "ok":
        status = "warn"
    if offline or updates or (internet and ((internet.get("loss") or 0) > 1 or (internet.get("latency") or 0) > 60)):
        status = "warn"
    if gw_down or any(kind(d) == "switch" for d in offline) or len(offline) >= 3 or \
            (internet and (internet.get("downtimeMin") or 0) >= 10):
        status = "down"

    cams = camera_summary(d2.get("cameras"), alert)
    fo = failover_summary(d2, state, t)

    # alerts: keep 30 days, newest first; info items don't repeat each run
    keep = [a for a in state.get("alerts", []) if t - a["at"] < 30 * 864e5]
    for a in alerts:
        if a["level"] == "info" and any(re.sub(r"[\d.]+%", "#", b["text"]) == re.sub(r"[\d.]+%", "#", a["text"]) and t - b["at"] < 7 * 864e5 for b in keep):
            continue
        keep.append(a)
    seen_info, tidy = set(), []
    for a in sorted(keep, key=lambda a: -a["at"]):  # newest first; one line per repeated info alert
        k = re.sub(r"[\d.]+%", "#", a["text"])
        if a["level"] == "info" and k in seen_info:
            continue
        seen_info.add(k)
        tidy.append(a)
    state["alerts"] = tidy[:200]

    # daily history (30 days): today's line is updated each run
    day = dt.datetime.fromtimestamp(t / 1000).strftime("%Y-%m-%d")
    hist = [h for h in state.get("history", []) if h.get("d") != day]
    prev = next((h for h in state.get("history", []) if h.get("d") == day), {})
    hist.append({"d": day, "online": len(online), "total": len(managed),
                 "clients": max(wifi_clients, int(num(prev.get("clients")))),
                 "latency": internet.get("latency") if internet else None,
                 "down": internet.get("down") if internet else None,
                 "experience": extra.get("wifiExperience"),
                 "loss": internet.get("loss") if internet else None,
                 "outages": max(int(num((internet or {}).get("outages24h"))), int(num(prev.get("outages")))),
                 "retry": round(sum((a.get("retry") or 0) * (a.get("clients") or 0) for a in aps) / max(1, sum(a.get("clients") or 0 for a in aps)), 1) if aps else None,
                 "runs": int(num(prev.get("runs"))) + 1})
    # two internet lines (15 Dec 2026): False = checked, only one line in use; None = couldn't be read this time, so keep
    # the last good reading for up to 2 days rather than have the section come and go on the client's hub
    lines = d2.get("lines")
    if lines:
        state["lines"] = lines
    elif lines is False:
        state.pop("lines", None)
    else:
        lines = state.get("lines")
        if lines and t - num(lines.get("at")) > 2 * 86400000:
            lines = None
    lines = lines or None
    if lines:
        fo = dict(fo or {}, hasBackup=True, mode="both lines in use at once" if lines.get("mode") == "DISTRIBUTED" else "second line on standby",
                  note="See lines: each line's drops, and whether the other covered, are there. Do not say the backup hasn't been needed without checking lines.events.")
        if internet is not None:
            internet["line"] = lines["lines"][0]["name"]
    state["history"] = sorted(hist, key=lambda h: h["d"])[-400:]
    save_json(statep, state)

    rec = {"clientId": cid, "site": cfg["client"], "consoleId": hashlib.sha256(str(host.get("id")).encode()).hexdigest()[:8], "checkedAt": t,
           "status": status, "statusWhy": why, "collector": VERSION,
           "devices": {"total": len(managed), "online": len(online), "offline": len(offline), "updates": len(updates),
                       "aps": int(num(counts.get("wifiDevice"))) or sum(1 for d in managed if kind(d) == "ap"),
                       "switches": int(num(counts.get("wiredDevice"))) or sum(1 for d in managed if kind(d) == "switch"),
                       "offlineNames": [d.get("name") or d.get("model") for d in offline], "missingNames": missing_names},
           "wifi": {"clients": wifi_clients, "weak": weak, "retry": num(pct.get("txRetry")) or None, "aps": aps,
                    "experience": extra.get("wifiExperience"), "connect": extra.get("connect"), "bands": extra.get("bands"),
                    "neighbours": extra.get("neighbours")},
           "wired": wired_clients, "internet": dict(internet or {}, doubleNat=extra.get("doubleNat")) if internet is not None else None,
           "security": extra.get("security"), "usage": extra.get("usage"),
           "struggling": _struggle(d2, cfg), "deviceLists": _devlists(d2, cfg),
           "cameras": cams, "power": power, "ups": d2.get("ups"), "failover": fo,
           "lines": lines,
           "kit": extra.get("wiredKit"), "events24h": extra.get("events24h"),
           "alerts": state["alerts"][:50], "history": state["history"][-30:], "series": d2.get("series") if d2.get("ok") else None,
           "yearly": [[h["d"], h.get("latency"), h.get("loss"), h.get("clients"), h.get("retry"), h.get("experience"), h.get("outages")] for h in state["history"]]}
    save_json(os.path.join(MON, cid + ".json"), rec)
    return rec


def prune():
    root = os.path.join(PRIV, "raw")
    cut = (dt.date.today() - dt.timedelta(days=KEEP_RAW_DAYS)).strftime("%Y-%m-%d")
    if not os.path.isdir(root):
        return
    for cid in os.listdir(root):
        for day in os.listdir(os.path.join(root, cid)):
            if day < cut:
                d = os.path.join(root, cid, day)
                for f in os.listdir(d):
                    os.remove(os.path.join(d, f))
                os.rmdir(d)


def take_requests():
    """Read and remove every request file (the Mac relaunches us while the folder isn't empty)."""
    reqs = []
    if os.path.isdir(REQ):
        for f in sorted(os.listdir(REQ)):
            fp = os.path.join(REQ, f)
            if f.endswith(".json"):
                r = load_json(fp, {})
                if isinstance(r, dict):
                    reqs.append(r)
            try:
                os.remove(fp)
            except OSError:
                pass
    return reqs


SLOTS = [(6, 0), (9, 0), (12, 0), (15, 0), (18, 0), (22, 0)]  # must match the schedule in install.sh


def last_slot(now=None):
    """The most recent scheduled run time that has already passed."""
    now = now or dt.datetime.now()
    c = []
    for back in (0, 1):
        d = (now - dt.timedelta(days=back)).date()
        for h, m in SLOTS:
            t = dt.datetime.combine(d, dt.time(h, m))
            if t <= now:
                c.append(t)
    return max(c)


def main():
    os.makedirs(MON, exist_ok=True)
    os.makedirs(REQ, exist_ok=True)
    os.makedirs(PRIV, exist_ok=True)
    os.chmod(PRIV, 0o700)
    args = sys.argv[1:]
    # one run at a time (a scheduled run and a "refresh now" can overlap)
    lock = open(os.path.join(PRIV, "run.lock"), "w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    reqs, ids = [], None
    lastp = os.path.join(PRIV, "last_full_run.json")
    if "--catchup" in args:
        slot = last_slot()
        last = load_json(lastp, {}).get("at", 0)
        if last >= slot.timestamp() * 1000:
            return  # nothing missed
        log("Catching up: the %s run was missed (Mac off or asleep)" % slot.strftime("%-I%p %a").lower())
        for i in range(6):  # the network can take a minute after the Mac starts
            if subprocess.run(["curl", "-s", "-o", "/dev/null", "--max-time", "10", API]).returncode == 0:
                break
            time.sleep(30)
    if "--requests" in args:
        reqs = take_requests()
        if not reqs:
            return
        want = {str(r.get("site") or "all") for r in reqs}
        ids = None if "all" in want else want
        log("Refresh requested from the app: %s" % (", ".join(sorted(want))))
    key = api_key()
    if any(r.get("list") for r in reqs):
        # names only: which consoles/sites this key can see, so a client's match word can be set
        hosts = get_all("/v1/hosts", key)
        sites = get_all("/v1/sites", key)
        out = []
        for h in hosts:
            s = next((x for x in sites if x.get("hostId") == h.get("id")), {})
            c = ((s.get("statistics") or {}).get("counts") or {})
            rs = h.get("reportedState") or {}
            hw = rs.get("hardware") or {}
            out.append({"console": name_of_host(h) or "(no name)", "site": (s.get("meta") or {}).get("desc", "?"), "devices": c.get("totalDevice"),
                        "model": hw.get("shortname") or hw.get("name") or h.get("type"), "state": rs.get("state"), "seen": h.get("lastConnectionStateChange")})
        save_json(os.path.join(OUT, "consoles.json"), out)
        log("Listed %d consoles for the app" % len(out))
        for r in reqs:
            save_json(os.path.join(OUT, "requests-done", "%s.json" % r.get("id", "req")), {"id": r.get("id"), "doneAt": now_ms(), "ok": True, "list": True})
        return
    if any(r.get("probe") for r in reqs):
        import almond_probe
        hosts, sites = get_all("/v1/hosts", key), get_all("/v1/sites", key)
        for cfg in load_json(os.path.join(HERE, "sites.json"), []):
            if ids and cfg["clientId"] not in ids:
                continue
            h = pick_host(cfg, hosts, sites)
            if h:
                almond_probe.probe(key, h.get("id"), cfg["match"], os.path.join(OUT, "probe-%s.json" % cfg["clientId"]))
                log("%s: checked which extra data is available" % cfg["client"])
        for r in reqs:
            save_json(os.path.join(OUT, "requests-done", "%s.json" % r.get("id", "req")), {"id": r.get("id"), "doneAt": now_ms(), "ok": True, "probe": True})
        return
    if "--list" in args:
        hosts = get_all("/v1/hosts", key)
        sites = get_all("/v1/sites", key)
        print("Consoles this key can see:")
        for h in hosts:
            s = next((x for x in sites if x.get("hostId") == h.get("id")), {})
            c = ((s.get("statistics") or {}).get("counts") or {})
            print("  - %-30s site: %-20s devices: %s" % (name_of_host(h) or "(no name)",
                  (s.get("meta") or {}).get("desc", "?"), c.get("totalDevice", "?")))
        return
    only = None
    if "--test" in args:
        i = args.index("--test")
        only = args[i + 1] if len(args) > i + 1 and not args[i + 1].startswith("-") else None
    done = os.path.join(OUT, "requests-done")
    try:
        raws = collect(key, only, ids)
    except ApiError as e:
        for r in reqs:
            save_json(os.path.join(done, "%s.json" % r.get("id", "req")), {"id": r.get("id"), "doneAt": now_ms(), "ok": False, "error": str(e)[:300]})
        if "HTTP 401" in str(e) or "HTTP 403" in str(e):
            log("Stopped: UniFi didn't accept the API key. Make sure it's a Site Manager key (unifi.ui.com > API), "
                "not a key from the console's own Integrations page, then run install.sh again to replace it.")
        else:
            log("Stopped: %s" % e)
        sys.exit(1)
    for raw in raws:
        rec = summarise(raw)
        log("%s: %s, %d/%d devices online, %d on Wi-Fi%s" % (
            rec["site"], rec["status"], rec["devices"]["online"], rec["devices"]["total"], rec["wifi"]["clients"],
            (", internet %s ms" % rec["internet"]["latency"]) if rec["internet"] and rec["internet"].get("latency") is not None else ""))
        if "--test" in args:
            # what the API returned, as keys only (no values), so the summary can be checked
            save_json(os.path.join(OUT, "api-shape-%s.json" % rec["clientId"]),
                      {k: shape(raw[k]) for k in ("host", "site", "devices", "isp5m", "deep")})
            print(json.dumps(rec, indent=2))
    for r in reqs:
        save_json(os.path.join(done, "%s.json" % r.get("id", "req")),
                  {"id": r.get("id"), "doneAt": now_ms(), "ok": True, "sites": [x["client"]["clientId"] for x in raws]})
    if os.environ.get("ALMOND_NO_RAW"):
        return  # cloud: no raw folder to prune
    if not ids and not only and raws:
        save_json(lastp, {"at": now_ms()})  # a full run: counts for the catch-up check
    prune()


if __name__ == "__main__":
    main()
