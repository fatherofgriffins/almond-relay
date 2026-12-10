"""One-off probe (10 Dec 2026): how Protect marks line-crossing events and known (saved) number plates.
Stores only field NAMES, event type counts and yes/no counts: never plate text, names, faces or ids.
Runs only while collector/probe5.on exists, and only for the site whose name contains probe5.on's text."""
import json, os, time
import almond_deep as D

HERE = os.path.dirname(os.path.abspath(__file__))


def keys(o, pre="", out=None, depth=0):
    out = set() if out is None else out
    if depth > 4:
        return out
    if isinstance(o, dict):
        for k, v in o.items():
            out.add(pre + k + ":" + type(v).__name__)
            keys(v, pre + k + ".", out, depth + 1)
    elif isinstance(o, list) and o:
        keys(o[0], pre + "[].", out, depth + 1)
    return out


def run(key, host_id, label, out_dir):
    f = os.path.join(HERE, "probe5.on")
    if not os.path.exists(f):
        return
    want = (open(f).read().strip() or "Lundy").lower()
    if want not in (label or "").lower():
        return
    base = "%s/v1/connector/consoles/%s/proxy/protect/api" % (D.API, host_id)
    now = int(time.time() * 1000)
    evs = D.call("%s/events?start=%d&end=%d&limit=1000&orderDirection=DESC" % (base, now - 2 * 864e5, now), key)
    evs = evs if isinstance(evs, list) else ((evs or {}).get("data") or [])
    res = {"site": label, "events": len(evs), "types": {}, "smartTypes": {}, "plateEvents": {}, "fields": {}}
    for e in evs:
        t = str(e.get("type"))
        res["types"][t] = res["types"].get(t, 0) + 1
        for s in e.get("smartDetectTypes") or []:
            k = t + "/" + str(s)
            res["smartTypes"][k] = res["smartTypes"].get(k, 0) + 1
        ths = [x for x in ((e.get("metadata") or {}).get("detectedThumbnails") or []) if isinstance(x, dict)]
        if any(x.get("type") in ("vehicle", "licensePlate") and x.get("name") for x in ths):
            pe = res["plateEvents"].setdefault(t, {"n": 0, "groupName": 0, "groupMatched": 0, "known": 0})
            pe["n"] += 1
            for x in ths:
                g = x.get("group") or {}
                pe["groupName"] += 1 if g.get("name") else 0
                pe["groupMatched"] += 1 if (g.get("matchedName") or x.get("matchedName")) else 0
                pe["known"] += 1 if any(x.get(k) for k in ("isKnown", "known", "allowlisted", "userId")) else 0
            fl = res["fields"].setdefault(t, set())
            fl |= keys(e)
    res["fields"] = {k: sorted(v) for k, v in res["fields"].items()}
    for p in ("cameras", "smartDetectObjects", "smartDetectTracks", "lprs", "licensePlates", "vehicles", "people"):
        r = D.call("%s/%s" % (base, p), key)
        res.setdefault("endpoints", {})[p] = None if r is None else (type(r).__name__, len(r) if hasattr(r, "__len__") else 0)
        if p == "cameras" and isinstance(r, list):
            res["cameraFields"] = sorted(k for k in keys(r[0]) if any(w in k.lower() for w in ("line", "zone", "smart", "lpr", "plate")))[:120]
        time.sleep(0.3)
    os.makedirs(os.path.join(out_dir, "probe"), exist_ok=True)
    json.dump(res, open(os.path.join(out_dir, "probe", "probe5.json"), "w"), indent=1)
