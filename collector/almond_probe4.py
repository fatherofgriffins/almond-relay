"""One-off probe (8 Dec 2026): find where UniFi Network keeps application names for DPI ids (e.g. category 20, app 185).
Stores only which endpoints answered and any names matching the ids in use. Runs only while collector/probe4.on exists."""
import json, os, time
import almond_deep as D

PATHS = ["/v2/api/site/{s}/dpi/apps", "/v2/api/site/{s}/dpi/applications", "/v2/api/site/{s}/applications",
         "/v2/api/site/{s}/apps", "/v2/api/site/{s}/traffic/apps", "/v2/api/site/{s}/trafficrules/apps",
         "/v2/api/site/{s}/app-blocking/apps", "/v2/api/site/{s}/firewall/apps", "/v2/api/site/{s}/qos/apps",
         "/v2/api/dpi/apps", "/v2/api/dpi/applications", "/v2/api/applications", "/v2/api/apps",
         "/api/s/{s}/stat/dpi", "/api/s/{s}/rest/dpiapp", "/api/s/{s}/rest/dpigroup", "/v2/api/site/{s}/dpi/categories",
         "/v2/api/site/{s}/traffic-flows/apps", "/v2/api/site/{s}/app-routing/apps", "/v2/api/site/{s}/simple-app-block/apps"]


def find(o, want, hits, depth=0):
    if depth > 5:
        return
    if isinstance(o, dict):
        ids = {str(o.get(k)) for k in ("id", "app_id", "application", "app", "appId") if o.get(k) is not None}
        cat = {str(o.get(k)) for k in ("cat", "category", "category_id", "categoryId") if o.get(k) is not None}
        nm = o.get("name") or o.get("app_name") or o.get("display_name")
        for c, a in want:
            if str(a) in ids and (not cat or str(c) in cat) and nm:
                hits["%s.%s" % (c, a)] = str(nm)[:60]
        for v in o.values():
            find(v, want, hits, depth + 1)
    elif isinstance(o, list):
        for v in o[:20000]:
            find(v, want, hits, depth + 1)


def run(key, host_id, label, out_dir, want):
    if not os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe4.on")):
        return
    base = "%s/v1/connector/consoles/%s/proxy/network" % (D.API, host_id)
    res = {"site": label, "endpoints": {}, "names": {}}
    for p in PATHS:
        r = D.call(base + p.replace("{s}", "default"), key)
        time.sleep(0.3)
        if r is None:
            continue
        data = r.get("data") if isinstance(r, dict) and "data" in r else r
        res["endpoints"][p] = {"type": type(data).__name__, "len": len(data) if hasattr(data, "__len__") else None,
                               "firstKeys": sorted(data[0].keys())[:20] if isinstance(data, list) and data and isinstance(data[0], dict) else
                               (sorted(data.keys())[:20] if isinstance(data, dict) else None)}
        find(data, want, res["names"])
    os.makedirs(os.path.join(out_dir, "probe"), exist_ok=True)
    with open(os.path.join(out_dir, "probe", label.replace(" ", "_") + "-apps.json"), "w") as f:
        json.dump(res, f, indent=1)
