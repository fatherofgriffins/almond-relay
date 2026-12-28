"""One-off probe, 28 Dec 2026: what UniFi records when content filtering, ad blocking or intrusion prevention stops something.
Runs only for a site that has a marker file probe6-<clientId>.on next to this file (the collector checks), then the marker is removed.

Writes <out>/probe/cf-<site>.json with field names, policy names and types, risk labels and category-like values with counts.
Never keeps which device, person, address or website was involved: only names of fields, labels UniFi uses, and counts."""
import json, os, re, time
import almond_deep as D
import almond_flows as F

SKIP = re.compile(r"(ip|mac|host|domain|name_?client|client|user|device|hostname|url|sni|query|app_name)$", re.I)
CATLIKE = re.compile(r"(categ|threat|signature|reason|list|class|type|risk|severity|action|policy|rule|engine|tag)", re.I)


def walk(o, p, keys, vals):
    if isinstance(o, dict):
        for k, v in o.items():
            q = p + "." + k if p else k
            keys[q] = keys.get(q, 0) + 1
            walk(v, q, keys, vals)
    elif isinstance(o, list):
        for v in o[:10]:
            walk(v, p + "[]", keys, vals)
    else:
        leaf = p.split(".")[-1].rstrip("[]")
        if SKIP.search(leaf) or not CATLIKE.search(p):
            return
        if isinstance(o, (str, int, bool)) and len(str(o)) <= 60 and not re.fullmatch(r"[0-9a-f:.\-]{7,}", str(o), re.I):
            k = "%s = %s" % (p, o)
            vals[k] = vals.get(k, 0) + 1


def pull(key, base, t0, t1, label, **k):
    rows = []
    for pg in range(8):
        r = D.call(base + "/traffic-flows", key, F._body(t0, t1, pg, **k))
        if not isinstance(r, dict) or "data" not in r:
            return {"label": label, "error": "not readable", "rows": len(rows)} if not rows else rows
        rows += r["data"]
        if not r.get("has_next"):
            break
        time.sleep(0.3)
    return rows


def run(key, host_id, site, out_dir):
    base = "%s/v1/connector/consoles/%s/proxy/network/v2/api/site/default" % (D.API, host_id)
    now = int(time.time() * 1000)
    t0 = now - 7 * 86400000
    res = {"site": site, "at": now, "queries": {}}
    for label, k in (("contentFilter", {"policy_type": ["CONTENT_FILTERING"]}), ("adBlocking", {"policy_type": ["AD_BLOCKING"]}),
                     ("ips", {"policy_type": ["INTRUSION_PREVENTION"]}), ("blockedOut", {"action": ["blocked"], "direction": ["outgoing"]})):
        rows = pull(key, base, t0, now, label, **k)
        if isinstance(rows, dict):
            res["queries"][label] = rows
            continue
        keys, vals = {}, {}
        for x in rows:
            walk(x, "", keys, vals)
        res["queries"][label] = {"rows": len(rows), "sumCount": sum(int(x.get("count") or 1) for x in rows),
                                 "keys": dict(sorted(keys.items())), "values": dict(sorted(vals.items(), key=lambda v: -v[1])[:150])}
    for per in ("WEEK", "DAY"):
        w = D.call(base + "/traffic-flow-latest-statistics?period=%s&top=50" % per, key)
        if isinstance(w, dict):
            keys, vals = {}, {}
            walk(w, "", keys, vals)
            res["stats" + per] = {"keys": dict(sorted(keys.items())), "values": dict(sorted(vals.items(), key=lambda v: -v[1])[:150]),
                                  "byPolicy": [{k: p.get(k) for k in ("policy_type", "policy_name", "count", "risk", "category")}
                                               for p in (w.get("top_blocked_count_by_policy") or [])][:40]}
    d = os.path.join(out_dir, "probe")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "cf-%s.json" % re.sub(r"[^A-Za-z0-9]", "", site)), "w") as f:
        json.dump(res, f, indent=1)
    return res
