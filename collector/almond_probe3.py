"""One-off probe (8 Dec 2026): what face and number-plate detection data UniFi Protect exposes, so Shaun's
client hubs can show counts per camera. Stores only shapes and counts: never plate text, face images or names.
Runs only while collector/probe3.on exists."""
import json, os, time, hashlib
import almond_deep as D


def shape(o, depth=0):
    if depth > 4:
        return "…"
    if isinstance(o, dict):
        return {k: shape(v, depth + 1) for k, v in list(o.items())[:50]}
    if isinstance(o, list):
        return {"len": len(o), "first": shape(o[0], depth + 1) if o else None}
    return type(o).__name__


def run(key, host_id, label, out_dir):
    if not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe3.on")):
        return
    base = "%s/v1/connector/consoles/%s/proxy" % (D.API, host_id)
    b = D.call(base + "/protect/api/bootstrap", key)
    if not isinstance(b, dict):
        return
    now = int(time.time() * 1000)
    res = {"site": label, "at": now, "cameras": []}
    names = {}
    for c in b.get("cameras") or []:
        names[c.get("id")] = c.get("name")
        ff = c.get("featureFlags") or {}
        sd = c.get("smartDetectSettings") or {}
        res["cameras"].append({"name": c.get("name"), "model": c.get("marketName"),
                               "canDetect": ff.get("smartDetectTypes"), "audioTypes": ff.get("smartDetectAudioTypes"),
                               "detecting": sd.get("objectTypes"), "lpr": ff.get("hasLicensePlateRecognition") or ff.get("supportLpr"),
                               "faceFlags": {k: v for k, v in ff.items() if "face" in k.lower() or "lpr" in k.lower() or "plate" in k.lower()}})
    res["nvrFlags"] = {k: v for k, v in ((b.get("nvr") or {}).get("featureFlags") or {}).items()
                       if any(s in k.lower() for s in ("face", "lpr", "plate", "ai"))}
    ev = D.call(base + "/protect/api/events?start=%d&end=%d&limit=1000&orderDirection=DESC" % (now - 7 * 864e5, now), key)
    evs = ev if isinstance(ev, list) else (ev or {}).get("data") or []
    res["events"] = len(evs)
    types, per = {}, {}
    sample = {}
    uniq = {}
    for e in evs:
        for t in (e.get("smartDetectTypes") or []):
            types[t] = types.get(t, 0) + 1
            k = (names.get(e.get("camera")) or "?", t)
            per[k] = per.get(k, 0) + 1
            if t not in sample:
                sample[t] = shape({k2: e.get(k2) for k2 in ("metadata", "thumbnails", "smartDetectEvents", "detectedThumbnails")})
        md = e.get("metadata") or {}
        for t, path in (("plate", ("licensePlate", "name")), ("face", ("faceId",)), ("face2", ("face", "id"))):
            v = md
            for p in path:
                v = v.get(p) if isinstance(v, dict) else None
            if v:
                uniq.setdefault(t, set()).add(hashlib.sha256(str(v).encode()).hexdigest()[:8])
        for th in (md.get("detectedThumbnails") or []):
            if isinstance(th, dict):
                for t in ("face", "vehicle"):
                    if th.get("type") == t:
                        g = (th.get("group") or {}).get("id") or th.get("name")
                        if g:
                            uniq.setdefault("thumb-" + t, set()).add(hashlib.sha256(str(g).encode()).hexdigest()[:8])
    res["types"] = types
    res["perCamera"] = ["%s | %s | %d" % (k[0], k[1], v) for k, v in sorted(per.items())]
    res["uniqueCounts"] = {k: len(v) for k, v in uniq.items()}
    res["shapes"] = sample
    os.makedirs(os.path.join(out_dir, "probe"), exist_ok=True)
    with open(os.path.join(out_dir, "probe", label.replace(" ", "_") + "-detect.json"), "w") as f:
        json.dump(res, f, indent=1, default=str)
