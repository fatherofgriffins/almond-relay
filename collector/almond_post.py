"""Runs in the GitHub relay right after the collector (10 Dec 2026). No Claude involved.

1. Hub packs: for each site, a small ready-to-write copy of what its client hub shows (hub/network and hub/extras),
   about 3-5 KB instead of 13-70 KB, so the hourly Claude task only has to paste it.
   The only thing slimmed is chart detail: 24-hour charts use 30-minute points, 7-day charts 3-hour points
   (each point keeps the WORST value in its slot, so short drop-outs and spikes still show).
2. Alerts: compares each site with the last run and sends Shaun a push notification (ntfy) about anything new:
   a site going down or into "needs a look", new down/warn alerts, a site back to normal, a site with no new reading.
   Alert state lives in ALMOND_DATA_DIR/alertstate.json (saved encrypted with the rest of the state).
Privacy: hub packs carry only equipment names (never people's devices, MACs or IPs); notifications carry site
names and plain-English alert text only."""
import datetime, json, os, re, sys, time, urllib.request
from zoneinfo import ZoneInfo

OUT = os.environ.get("ALMOND_OUT_DIR", "out")
STATE = os.environ.get("ALMOND_DATA_DIR", "state")
TOPIC = os.environ.get("ALMOND_NTFY_TOPIC", "").strip()
NOW = int(time.time() * 1000)
MAC = re.compile(r"\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b", re.I)
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NAMES_OK = {"mwuvifkhljvfb8"}  # Ashwell Hall: David agreed device names may show on his hub (11 Dec 2026)

# Demo hubs (17 Dec 2026): clients not on a plan. Their hub pack changes once a day, at the first run after 6am UK, then holds.
# Shaun's own readings and alerts are not affected. Take a client out of this list when they join a plan.
DAILY = {"mwgzcz58jmvuug", "mwt94gp6vuevmc", "mxnxfby8sah0k4", "mwcm30zlr18hbv"}


def hold(cid, pack, held, day):
    """A demo client's pack for today: the one already held, or this new one if today's hasn't been taken yet."""
    h = held.get(cid) or {}
    if h.get("day") == day and h.get("pack"):
        return h["pack"]
    if pack.get("network"):  # only keep a good reading for the day
        held[cid] = {"day": day, "pack": pack}
        return pack
    return h.get("pack") or pack


def pick(d, keys):
    d = d or {}
    return {k: d.get(k) for k in keys if d.get(k) is not None}


def r1(v):
    return round(v, 1) if isinstance(v, float) else v


def bucket(rows, secs):
    """[[t, a, b, ...], ...] -> one row per `secs` slot, keeping the worst (largest) value of each column."""
    out, cur, key = [], None, None
    for row in rows or []:
        if not isinstance(row, list) or not row:
            continue
        t = row[0]
        if not isinstance(t, (int, float)):
            return [[r1(x) for x in r] for r in rows]  # daily rows ("2026-12-08", ...) stay as they are
        k = int(t // secs * secs)
        if k != key:
            if cur:
                out.append(cur)
            key, cur = k, [k] + list(row[1:])
        else:
            for i, v in enumerate(row[1:], 1):
                if isinstance(v, (int, float)) and (cur[i] is None or v > cur[i]):
                    cur[i] = v
    if cur:
        out.append(cur)
    return [[r1(x) for x in r] for r in out]


def network(m):
    w, s, i, dv = m.get("wifi") or {}, m.get("security") or {}, m.get("internet") or {}, m.get("devices") or {}
    geo = s.get("geo") or {}
    ser = m.get("series") or {}
    out = {
        "checkedAt": m.get("checkedAt"), "clientId": m.get("clientId"), "site": m.get("site"), "status": m.get("status"),
        "wifi": dict(pick(w, ["experience", "clients", "connect", "bands", "neighbours"]),
                     aps=[pick(a, ["name", "online", "clients", "experience", "signal", "weakestSignal", "interference",
                                   "busy", "retry", "drops", "uplinkMbps"]) for a in (w.get("aps") or [])]),
        "devices": pick(dv, ["online", "total", "offlineNames"]),
        "internet": pick(i, ["uptime", "latency", "outages24h", "monthGB", "line"]),
        "security": dict(pick(s, ["ipsOn", "signatures"]),
                         threats7d=(s.get("threats7d") or {}).get("count") if isinstance(s.get("threats7d"), dict) else s.get("threats7d"),
                         geo={"days": geo.get("days"), "events": geo.get("events"),
                              "points": [pick(p, ["country", "countryName", "city", "lat", "lon", "count", "blocked", "d7"])
                                         for p in (geo.get("points") or [])][:40]}),
        "usage": pick(m.get("usage"), ["days", "totalGB", "byType"]),
        "series": {"cols": ser.get("cols"), "1d": bucket(ser.get("1d"), 1800), "1w": bucket(ser.get("1w"), 10800),
                   "1m": bucket(ser.get("1m"), 86400)},
        "yearly": m.get("yearly"),
    }
    if m.get("clientId") in NAMES_OK:  # clients who have agreed to device names on their hub (Ashwell Hall, 11 Dec 2026)
        st = m.get("struggling") or {}
        rows = st.get("devices") if isinstance(st, dict) else st
        out["struggling"] = [pick(r, ["name", "kind", "ap", "band", "signal", "retry", "cause"]) for r in (rows or [])][:12]
    return out


def lines_pack(L):
    """Two internet lines, small enough for the hub task to paste (about 4-5 KB). Unpacked by hubkit/linekit.js.
    ev: [seconds, line 0/1, "d" drop | "l" losing data | "s" slow, seconds down or ms, 1 = moved to the other line + 2 = router restart]
    h / d: hourly for a day and daily for 30 days: [seconds, ms line 1, ms line 2, GB line 1, GB line 2]."""
    names = [x["name"] for x in L["lines"]][:2]
    evs = [e for e in L.get("events") or [] if e.get("line") in names]
    downs = [e for e in evs if e["type"] == "down"][:80]
    rest = [e for e in evs if e["type"] != "down"][:50]
    ev = [[int(e["t"] // 1000), names.index(e["line"]), {"down": "d", "loss": "l", "slow": "s"}[e["type"]], e.get("sec") or e.get("ms") or 0,
           (1 if e.get("moved") else 0) + (2 if e.get("restart") else 0)] for e in sorted(downs + rest, key=lambda e: -e["t"])]

    def roll(rows, secs):
        out = {}
        for r in rows or []:
            o = out.setdefault(int(r[0] // secs * secs), [[], [], 0.0, 0.0])
            for i in (0, 1):
                if r[1 + i] is not None:
                    o[i].append(r[1 + i])
                o[2 + i] += r[5 + i] or 0
        return [[t] + [round(sum(v) / len(v), 1) if v else None for v in o[:2]] + [round(o[2], 2), round(o[3], 2)] for t, o in sorted(out.items())]
    return {"v": 1, "at": L["at"], "mode": L.get("mode"), "routes": L.get("routes"), "bothDown": L.get("bothDown"), "lastRestart": L.get("lastRestart"),
            "lines": [pick(x, ["name", "weight", "online", "port", "linkMbps", "latency", "uptime30", "drops30", "downSec30", "longestSec",
                               "latency30", "loss30", "latencyLimit", "gb30", "gbMonth", "smartQueues", "speedTest"]) for x in L["lines"][:2]],
            "ev": ev, "h": roll(L.get("s24"), 3600), "d": roll(L.get("s30"), 86400)}


# what blocked connections were after, as one letter each, so the per-country breakdown stays small (27 Dec 2026).
# threat_live.js has the same letters; it grades them High / Medium / Low.
KIND = {"Known attacks": "K", "Remote access (SSH, Telnet, remote desktop)": "R", "Databases and file shares": "D", "Building and device controls": "B",
        "Web and router login pages": "W", "Cameras and recorders": "C", "Phone systems and email": "P", "Random probing": "S"}


def cats_pack(c):
    """{"1": {kind: n}, ...} -> {"1": "K3 S40", ...}; old flat {kind: n} (before 27 Dec) is dropped."""
    if not isinstance(c, dict) or not all(isinstance(v, dict) for v in c.values()):
        return None
    out = {r: " ".join("%s%d" % (KIND[k], v) for k, v in sorted(d.items(), key=lambda x: -x[1]) if k in KIND and v) for r, d in c.items()}
    return {r: s for r, s in out.items() if s} or None


def extras(m):
    c, p, u, f = m.get("cameras"), m.get("power") or {}, m.get("ups"), m.get("failover") or {}
    geo = (m.get("security") or {}).get("geo") or {}
    x = {"checkedAt": m.get("checkedAt")}
    if c:
        x["cameras"] = dict(pick(c, ["total", "online", "recording", "daysKept", "storageUsedPct", "recycling", "disks",
                                     "disksOk", "diskProblem", "raid"]),
                            cameras=[pick(k, ["name", "online", "recording", "days", "mode"]) for k in (c.get("cameras") or [])][:24])
        det = c.get("detections") or {}
        tot = det.get("total") or {}
        if tot.get("plates"):  # number plates only, as totals (faces stay in Shaun's app for now)
            x["cameras"]["vehicles"] = {k: tot.get(k) or {} for k in ("plates", "platesIn", "visitors")}
            x["cameras"]["vehicles"]["lineCrossing"] = bool(det.get("lineEvents"))
    x["power"] = {"days": p.get("days"),
                  "events": [dict(pick(e, ["at", "scope", "cause", "devices", "total", "minutes"]), names=(e.get("names") or [])[:8])
                             for e in (p.get("events") or [])]}
    if u:
        x["ups"] = pick(u, ["name", "online", "batteryPct", "runtimeMin", "onBattery"])
    if m.get("lines"):  # two lines in use: the hub shows "Your Internet" in place of the simple backup card
        x["lines"] = lines_pack(m["lines"])
    else:
        x["failover"] = pick(f, ["hasBackup", "active", "days"])
    try:
        import almond_devices
        dv = almond_devices.for_hub(m.get("deviceLists"), m.get("clientId") in NAMES_OK)
        if dv:
            x["devices"] = dv
    except Exception as e:
        print("device lists:", str(e)[:100], file=sys.stderr)
    x["protection"] = pick(((m.get("security") or {}).get("protection")), ["adBlocking", "dnsFiltering", "honeypot"])
    if geo.get("ads7d") is not None:
        x["ads7d"] = geo["ads7d"]
    pts = [pick(q, ["country", "countryName", "city", "lat", "lon", "count", "blocked", "d7", "d1"]) for q in (geo.get("points") or [])][:40]
    for q, src in zip(pts[:15], (geo.get("points") or [])[:15]):  # the breakdown for the 15 busiest countries
        k = cats_pack(src.get("cats"))
        if k:
            q["k"] = k
    x["geo"] = {"days": geo.get("days"), "events": geo.get("events"), "since": geo.get("since"), "totals": geo.get("totals"), "kinds": geo.get("kinds"), "points": pts}
    w = geo.get("wins")
    if isinstance(w, dict):  # "Stopped by your UniFi system" (28 Dec 2026): counts and category names only
        x["geo"]["wins"] = {k: w.get(k) for k in ("since", "on", "1", "7", "30") if w.get(k) is not None}
    return x


def clean(obj):
    txt = json.dumps(obj, separators=(",", ":"))
    return txt if not (MAC.search(txt) or IP.search(txt)) else None


def push(lines, high):
    if not TOPIC or not lines:
        return
    body = "\n".join(lines)[:3800].encode()
    req = urllib.request.Request("https://ntfy.sh/" + TOPIC, data=body, method="POST",
                                 headers={"Title": "Almond IT monitoring", "Priority": "high" if high else "default",
                                          "Tags": "rotating_light" if high else "satellite"})
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print("push failed:", str(e)[:100], file=sys.stderr)


def main():
    mon = os.path.join(OUT, "monitor")
    packs = os.path.join(OUT, "hubpack")
    os.makedirs(packs, exist_ok=True)
    sites = {}
    hp = os.path.join(STATE, "demohold.json")
    try:
        held = json.load(open(hp))
    except Exception:
        held = {}
    day = (datetime.datetime.now(ZoneInfo("Europe/London")) - datetime.timedelta(hours=6)).strftime("%Y-%m-%d")
    for fn in sorted(os.listdir(mon)) if os.path.isdir(mon) else []:
        if not fn.endswith(".json"):
            continue
        try:
            m = json.load(open(os.path.join(mon, fn)))
        except Exception:
            continue
        cid = m.get("clientId") or fn[:-5]
        sites[cid] = m
        n, x = clean(network(m)), clean(extras(m))
        pack = {"clientId": cid, "site": m.get("site"), "checkedAt": m.get("checkedAt"), "builtAt": NOW,
                "network": json.loads(n) if n else None, "extras": json.loads(x) if x else None,
                "skipped": [k for k, v in (("network", n), ("extras", x)) if not v]}
        if cid in DAILY:
            pack = hold(cid, pack, held, day)
        with open(os.path.join(packs, cid + ".json"), "w") as fh:
            json.dump(pack, fh, separators=(",", ":"))
    os.makedirs(STATE, exist_ok=True)
    with open(hp, "w") as fh:
        json.dump({k: v for k, v in held.items() if k in DAILY}, fh, separators=(",", ":"))
    # alerts
    path = os.path.join(STATE, "alertstate.json")
    try:
        st = json.load(open(path))
    except Exception:
        st = {"sites": {}}
    lines, high = [], False
    for cid, m in sites.items():
        name, status = m.get("site") or cid, m.get("status") or "ok"
        prev = st["sites"].get(cid)
        keys = ["%s|%s" % (a.get("at"), a.get("text")) for a in (m.get("alerts") or [])
                if a.get("level") in ("down", "warn") and NOW - (a.get("at") or 0) < 48 * 3600e3]
        if prev is not None:
            new = [a for a in (m.get("alerts") or []) if a.get("level") in ("down", "warn")
                   and "%s|%s" % (a.get("at"), a.get("text")) in keys and "%s|%s" % (a.get("at"), a.get("text")) not in prev.get("seen", [])]
            if status == "down" and prev.get("status") != "down":
                lines.append("%s is DOWN%s" % (name, (": " + "; ".join(m.get("statusWhy") or [])) if m.get("statusWhy") else ""))
                high = True
            elif status == "warn" and prev.get("status") == "ok":
                lines.append("%s needs a look%s" % (name, (": " + "; ".join(m.get("statusWhy") or [])) if m.get("statusWhy") else ""))
            elif status == "ok" and prev.get("status") == "down":
                lines.append("%s is back to normal" % name)
            for a in new[:4]:
                lines.append("%s: %s" % (name, a.get("text")))
                high = high or a.get("level") == "down"
            age = NOW - (m.get("checkedAt") or NOW)
            if age > 2 * 3600e3 and not prev.get("staleSent"):
                lines.append("%s: no new reading for %d hours" % (name, age // 3600e3))
        st["sites"][cid] = {"status": status, "name": name, "seen": keys,
                            "staleSent": bool(NOW - (m.get("checkedAt") or NOW) > 2 * 3600e3)}
    push(lines, high)
    os.makedirs(STATE, exist_ok=True)
    with open(path, "w") as fh:
        json.dump(st, fh)
    print("packs %d, alert lines %d" % (len(sites), len(lines)))


if __name__ == "__main__":
    main()
