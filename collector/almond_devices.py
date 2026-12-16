"""Two short device lists for the client hubs and Shaun's app (16 Dec 2026):
  hogs    - what used the most internet over 7 days (amounts only, never which sites or apps)
  trouble - Wi-Fi devices resending a lot, dropping off a lot or on a weak signal
Each row carries a make-and-model `label` (safe for a hub) and the device's own `name` (Shaun's app, and hubs whose client agreed).
MAC and IP addresses are used here to match things up and never leave this function."""
import hashlib
import re
import time
import almond_deep as D

MOBILE = re.compile(r"iphone|ipad|galaxy|pixel|macbook|laptop|\bwatch\b|notebook|surface|thinkpad|phone\b", re.I)
HINT = [("Apple iPhone", r"iphone"), ("Apple iPad", r"ipad"), ("Apple MacBook", r"macbook|\bmbp\b"), ("Apple Mac", r"\bimac\b|mac-?mini"), ("Apple TV", r"apple-?tv"),
        ("Apple Watch", r"watch"), ("Samsung Galaxy", r"galaxy"), ("Google Pixel", r"pixel"), ("PlayStation", r"playstation|\bps[45]\b"), ("Xbox", r"xbox"),
        ("Windows computer", r"desktop-|laptop-|\bsurface\b"), ("Android phone or tablet", r"android")]
JUNK = re.compile(r"officially xerox|^$", re.I)
KIND = [("tv / streamer", re.compile(r"smart ?tv|apple tv|fire tv|roku|chromecast|\btv\b", re.I)), ("camera", re.compile(r"camera|doorbell|dvr|nvr", re.I)),
        ("speaker", re.compile(r"sonos|homepod|beolab|echo|speaker", re.I))]


def _maker(oui):
    o = re.sub(r"[,.]?\s*\b(inc|ltd|co|corp|corporate|corporation|llc|gmbh|kg|a/s|limited|technology|technologies|electronics|solutions|innotek|manufacturing|company|semiconductor|appliances|international|group|s\.?p\.?a|& cie)\b\.?", "", oui or "", flags=re.I)
    o = re.sub(r"\(.*?\)", " ", o)
    o = re.sub(r"[\s,.&-]+$", "", re.sub(r"\s+", " ", o)).strip()
    return "" if JUNK.search(oui or "") else o


def label(model, oui, kind, name=""):
    """Make and model. The device's own name is only used to spot its type ("Sams-iPhone" -> "Apple iPhone"), never shown."""
    m = re.sub(r"^Generic\s+", "", (model or "").strip()).replace("SmartTV", "smart TV")
    if m:
        return m[:48]
    for lab, rx in HINT:
        if re.search(rx, name or "", re.I):
            return lab
    k = {"camera": "camera", "speaker": "speaker", "tv / streamer": "TV or streamer", "smart home": "smart-home device", "printer": "printer",
         "games console": "games console", "appliance": "appliance"}.get(kind, "device")
    mk = _maker(oui)
    return ("%s %s" % (mk, k))[:48] if mk else ("Phone or other device" if k == "device" else k[0].upper() + k[1:])


def build(key, base, site, sta, apn, traffic, events):
    """events: the last 24 hours of the console's log (already fetched)."""
    now = int(time.time())
    act = D.call(base + "/v2/api/site/%s/clients/active?includeTrafficUsage=true&includeUnifiDevices=false" % site, key)
    act = {c.get("mac"): c for c in act if isinstance(c, dict)} if isinstance(act, list) else {}
    # devices that used data this week but aren't connected right now (phones out of the house, TVs switched off)
    old = D.call(base + "/v2/api/site/%s/clients/history?onlyNonBlocked=true&includeUnifiDevices=false&withinHours=168" % site, key)
    hist = {c.get("mac"): c for c in old if isinstance(c, dict)} if isinstance(old, list) else {}
    drops = {}
    for e in events or []:
        if "CLIENT_DISCONNECTED_WIRELESS" in str(e.get("key")):
            i = str(((e.get("parameters") or {}).get("CLIENT") or {}).get("id") or "").lower()
            drops[i] = drops.get(i, 0) + 1
    S = {c.get("mac"): c for c in sta or []}

    def who(mac, extra=None):
        a, c, x = act.get(mac) or hist.get(mac) or {}, S.get(mac) or {}, extra or {}
        oui = a.get("oui") or c.get("oui") or x.get("oui") or ""
        name = c.get("name") or c.get("hostname") or x.get("name") or x.get("hostname") or a.get("display_name") or ""
        name = re.sub(r"[-_ ]?([0-9A-Fa-f]{10,})", lambda m: " (…%s)" % m.group(1)[-4:].upper(), re.sub(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", "", name)).strip()
        model = a.get("model_name") or ""
        kind = D._kind(name, oui)
        if kind == "personal":
            kind = next((k for k, rx in KIND if rx.search(model)), kind)
        wired = bool(c.get("is_wired")) or a.get("type") == "WIRED"
        ap = "" if wired else (apn.get(c.get("ap_mac")) or "")
        lab = label(model, oui, kind, name)
        cat = int(D.n((a.get("fingerprint") or {}).get("dev_cat") or c.get("dev_cat")))
        mob = cat in (1, 44) or bool(MOBILE.search(model + " " + name)) or (kind == "personal" and not oui and not model)
        return {"id": hashlib.sha256(str(mac).encode()).hexdigest()[:8], "name": name or lab, "label": lab, "kind": kind, "ap": ap, "wired": wired,
                "band": None if wired else D.BANDS.get(c.get("radio"), c.get("radio"))}, mob

    # who is using the most
    rows, days = [], 7
    for c in traffic.get("client_usage_by_app") or []:
        cl = c.get("client") or {}
        b = sum(D.n(a.get("total_bytes")) for a in c.get("usage_by_app") or [])
        rows.append((b, cl.get("mac"), cl))
    if not rows:  # no UniFi router: the access points' own count for the last day
        rows, days = [(D.n(a.get("usage_bytes")), m, a) for m, a in act.items()], 1
    tot = sum(r[0] for r in rows) or 0
    hogs = []
    for b, mac, cl in sorted(rows, key=lambda r: -r[0])[:10]:
        if b < 5e7:
            break
        w, _ = who(mac, cl)
        hogs.append(dict({k: v for k, v in w.items() if v not in (None, "")}, gb=round(b / 1e9, 1), pct=round(100 * b / tot)))

    # who is having trouble
    bad = []
    for c in sta or []:
        if c.get("is_wired"):
            continue
        mac = c.get("mac")
        att, pct = D.n(c.get("wifi_tx_attempts")), c.get("wifi_tx_retries_percentage")
        pct = D.n(pct) if pct is not None else (100.0 * D.n(c.get("tx_retries")) / att if att else 0)
        if att < 300:
            pct = 0
        w, mob = who(mac)
        dr = drops.get(str(mac).lower(), 0)
        need = 20 if mob else 6  # phones and laptops drop off every time they sleep or leave, so they need far more to count
        sig = int(D.n(c.get("signal"))) if c.get("signal") is not None else None
        pts = (pct / 10 if pct >= 15 else 0) + (min(5.0, 2.0 * dr / need) if dr >= need else 0) + (2 if sig is not None and sig <= -75 else 0)
        if not pts:
            continue
        if pct >= 15 or (sig is not None and sig <= -72):
            cause = D._cause(pct, sig, w["band"], w["kind"])
        else:
            cause = "Good signal but keeps dropping off: often the device itself, or its power-saving."
        bad.append((pts, dict({k: v for k, v in w.items() if v not in (None, "", False)}, signal=sig, retry=round(pct) if pct >= 15 else None,
                              drops=dr if dr >= need else None, cause=cause)))
    bad.sort(key=lambda x: -x[0])
    return {"days": days, "totalGB": round(tot / 1e9, 1), "hogs": hogs, "checked": sum(1 for c in sta or [] if not c.get("is_wired")),
            "troubled": len(bad), "trouble": [{k: v for k, v in b[1].items() if v is not None} for b in bad[:10]]}


def anonymise(dv, labels):
    """For sites whose data agreement rules names out: type labels only."""
    num, seen = {}, {}
    for lst in ("hogs", "trouble"):
        for r in (dv or {}).get(lst) or []:
            lab, me = labels.get(r.get("kind"), "Device"), (r.get("kind"), r.get("name"), r.get("id"))
            if me not in num:
                seen[lab] = seen.get(lab, 0) + 1
                num[me] = "%s %d" % (lab, seen[lab])
            r["name"] = r["label"] = num[me]
    return dv


def for_hub(dv, names_ok):
    """What a client hub may show: make and model, or the device's own name where the client has agreed."""
    if not dv or dv.get("error"):
        return None
    # two of the same thing (six Ring doorbells, several unidentified phones) are numbered, the same way in both lists
    same = {}
    for r in (dv.get("hogs") or []) + (dv.get("trouble") or []):
        L = same.setdefault(r.get("label"), [])
        if r.get("id") not in L:
            L.append(r.get("id"))

    def row(r, keys):
        o = {k: r[k] for k in keys if r.get(k) not in (None, False)}
        L = same.get(r.get("label")) or []
        o["name"] = re.sub(r" [0-9a-f]{2}:[0-9a-f]{2}$", "", r.get("name") or "") if names_ok else r.get("label") + (" %d" % (L.index(r.get("id")) + 1) if len(L) > 1 else "")
        return o
    return {"days": dv.get("days"), "totalGB": dv.get("totalGB"), "checked": dv.get("checked"), "troubled": dv.get("troubled"),
            "hogs": [row(r, ["ap", "wired", "gb", "pct"]) for r in dv.get("hogs") or []],
            "trouble": [row(r, ["ap", "band", "signal", "retry", "drops"]) for r in dv.get("trouble") or []]}
