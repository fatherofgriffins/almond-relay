"""Unwanted connections turned away by the UniFi gateway, for the threat map (23 Dec 2026).

UniFi moved these from stat/ips/event (now a 404) to Insights > Flows (v2 traffic-flows). A gateway may keep only about a day of
flows, so this keeps its own running tally in <data dir>/flows/<clientId>.json: hour by hour for 2 days,
then day by day for 31 days. Countries and counts only: IP addresses are never stored.

What counts: connections from outside that the firewall refused ("Block All Traffic"), and anything intrusion prevention caught.
What does not: "Block Invalid Traffic" (late replies from websites people were using: normal, not an attempt to get in), and
anything with no country (the provider's own equipment). UniFi also files some late replies under "Block All Traffic": they come FROM a web,
mail or push port TO a high port, so late_reply() leaves them out."""
import json, os, time
import almond_deep as D

CC = {r.split("|")[0]: (r.split("|")[1], float(r.split("|")[2]), float(r.split("|")[3])) for r in (
    "AD|Andorra|42.5|1.5;AE|United Arab Emirates|24|54;AF|Afghanistan|33|65;AG|Antigua and Barbuda|17.1|-61.8;AI|Anguilla|18.3|-63.2;AL"
    "|Albania|41|20;AM|Armenia|40|45;AO|Angola|-12.5|18.5;AQ|Antarctica|-90|0;AR|Argentina|-34|-64;AS|American Samoa|-14.3|-170;AT|Aust"
    "ria|47.3|13.3;AU|Australia|-33|148;AW|Aruba|12.5|-70;AX|Åland Islands|60.1|19.9;AZ|Azerbaijan|40.5|47.5;BA|Bosnia and Herzegovina|"
    "44|18;BB|Barbados|13.2|-59.5;BD|Bangladesh|24|90;BE|Belgium|50.8|4;BF|Burkina Faso|13|-2;BG|Bulgaria|43|25;BH|Bahrain|26|50.5;BI|B"
    "urundi|-3.5|30;BJ|Benin|9.5|2.3;BL|Saint Barthélemy|18.5|-63.4;BM|Bermuda|32.3|-64.8;BN|Brunei|4.5|114.7;BO|Bolivia|-17|-65;BQ|Car"
    "ibbean Netherlands|12.2|-68.3;BR|Brazil|-15|-48;BS|Bahamas|24.3|-76;BT|Bhutan|27.5|90.5;BV|Bouvet Island|-54.4|3.4;BW|Botswana|-22"
    "|24;BY|Belarus|53|28;BZ|Belize|17.3|-88.8;CA|Canada|45.5|-75;CC|Cocos (Keeling) Islands|-12.5|96.8;CD|DR Congo|0|25;CF|Central Afr"
    "ican Republic|7|21;CG|Republic of the Congo|-1|15;CH|Switzerland|47|8;CI|Ivory Coast|8|-5;CK|Cook Islands|-21.2|-159.8;CL|Chile|-3"
    "0|-71;CM|Cameroon|6|12;CN|China|34|108;CO|Colombia|4|-72;CR|Costa Rica|10|-84;CU|Cuba|21.5|-80;CV|Cape Verde|16|-24;CW|Curaçao|12."
    "1|-68.9;CX|Christmas Island|-10.5|105.7;CY|Cyprus|35|33;CZ|Czechia|49.8|15.5;DE|Germany|51|9;DJ|Djibouti|11.5|43;DK|Denmark|56|10;"
    "DM|Dominica|15.4|-61.3;DO|Dominican Republic|19|-70.7;DZ|Algeria|28|3;EC|Ecuador|-2|-77.5;EE|Estonia|59|26;EG|Egypt|27|30;EH|Weste"
    "rn Sahara|24.5|-13;ER|Eritrea|15|39;ES|Spain|40|-4;ET|Ethiopia|8|38;FI|Finland|64|26;FJ|Fiji|-18|175;FK|Falkland Islands|-51.8|-59"
    ";FM|Micronesia|6.9|158.3;FO|Faroe Islands|62|-7;FR|France|47|2.5;GA|Gabon|-1|11.8;GB|United Kingdom|52.5|-1.5;GD|Grenada|12.1|-61."
    "7;GE|Georgia|42|43.5;GF|French Guiana|4|-53;GG|Guernsey|49.5|-2.6;GH|Ghana|8|-2;GI|Gibraltar|36.1|-5.3;GL|Greenland|72|-40;GM|Gamb"
    "ia|13.5|-16.6;GN|Guinea|11|-10;GP|Guadeloupe|16.3|-61.6;GQ|Equatorial Guinea|2|10;GR|Greece|39|22;GS|South Georgia|-54.5|-37;GT|Gu"
    "atemala|15.5|-90.3;GU|Guam|13.5|144.8;GW|Guinea-Bissau|12|-15;GY|Guyana|5|-59;HK|Hong Kong|22.3|114.2;HM|Heard Island and McDonald"
    " Islands|-53.1|72.5;HN|Honduras|15|-86.5;HR|Croatia|45.2|15.5;HT|Haiti|19|-72.4;HU|Hungary|47|20;ID|Indonesia|-5|120;IE|Ireland|53"
    "|-8;IL|Israel|31.5|35.1;IM|Isle of Man|54.3|-4.5;IN|India|20|77;IO|British Indian Ocean Territory|-6|71.5;IQ|Iraq|33|44;IR|Iran|32"
    "|53;IS|Iceland|65|-18;IT|Italy|42.8|12.8;JE|Jersey|49.3|-2.2;JM|Jamaica|18.3|-77.5;JO|Jordan|31|36;JP|Japan|36|138;KE|Kenya|1|38;K"
    "G|Kyrgyzstan|41|75;KH|Cambodia|13|105;KI|Kiribati|1.4|173;KM|Comoros|-12.2|44.3;KN|Saint Kitts and Nevis|17.3|-62.8;KP|North Korea"
    "|40|127;KR|South Korea|37|127.5;KW|Kuwait|29.5|45.8;KY|Cayman Islands|19.5|-80.5;KZ|Kazakhstan|48|68;LA|Laos|18|105;LB|Lebanon|33."
    "8|35.8;LC|Saint Lucia|13.9|-61;LI|Liechtenstein|47.3|9.5;LK|Sri Lanka|7|81;LR|Liberia|6.5|-9.5;LS|Lesotho|-29.5|28.5;LT|Lithuania|"
    "56|24;LU|Luxembourg|49.8|6.2;LV|Latvia|57|25;LY|Libya|25|17;MA|Morocco|32|-5;MC|Monaco|43.7|7.4;MD|Moldova|47|29;ME|Montenegro|42."
    "5|19.3;MF|Saint Martin|18.1|-64;MG|Madagascar|-20|47;MH|Marshall Islands|9|168;MK|North Macedonia|41.8|22;ML|Mali|17|-4;MM|Myanmar"
    "|22|98;MN|Mongolia|46|105;MO|Macau|22.2|113.5;MP|Northern Mariana Islands|15.2|145.8;MQ|Martinique|14.7|-61;MR|Mauritania|20|-12;M"
    "S|Montserrat|16.8|-62.2;MT|Malta|35.8|14.6;MU|Mauritius|-20.3|57.5;MV|Maldives|3.3|73;MW|Malawi|-13.5|34;MX|Mexico|23|-102;MY|Mala"
    "ysia|2.5|112.5;MZ|Mozambique|-18.3|35;NA|Namibia|-22|17;NC|New Caledonia|-21.5|165.5;NE|Niger|16|8;NF|Norfolk Island|-29|167.9;NG|"
    "Nigeria|10|8;NI|Nicaragua|13|-85;NL|Netherlands|52.5|5.8;NO|Norway|62|10;NP|Nepal|28|84;NR|Nauru|-0.5|166.9;NU|Niue|-19|-169.9;NZ|"
    "New Zealand|-41|174;OM|Oman|21|57;PA|Panama|9|-80;PE|Peru|-10|-76;PF|French Polynesia|-15|-140;PG|Papua New Guinea|-6|147;PH|Phili"
    "ppines|13|122;PK|Pakistan|30|70;PL|Poland|52|20;PM|Saint Pierre and Miquelon|46.8|-56.3;PN|Pitcairn Islands|-25.1|-130.1;PR|Puerto"
    " Rico|18.3|-66.5;PS|Palestine|31.9|35.2;PT|Portugal|39.5|-8;PW|Palau|7.5|134.5;PY|Paraguay|-23|-58;QA|Qatar|25.5|51.3;RE|Réunion|-"
    "21.1|55.5;RO|Romania|46|25;RS|Serbia|44|21;RU|Russia|56|38;RW|Rwanda|-2|30;SA|Saudi Arabia|25|45;SB|Solomon Islands|-8|159;SC|Seyc"
    "helles|-4.6|55.7;SD|Sudan|15|30;SE|Sweden|62|15;SG|Singapore|1.4|103.8;SH|Saint Helena, Ascension and Tristan da Cunha|-15.9|-5.7;"
    "SI|Slovenia|46.1|14.8;SJ|Svalbard and Jan Mayen|78|20;SK|Slovakia|48.7|19.5;SL|Sierra Leone|8.5|-11.5;SM|San Marino|43.8|12.4;SN|S"
    "enegal|14|-14;SO|Somalia|10|49;SR|Suriname|4|-56;SS|South Sudan|7|30;ST|São Tomé and Príncipe|1|7;SV|El Salvador|13.8|-88.9;SX|Sin"
    "t Maarten|18|-63;SY|Syria|35|38;SZ|Eswatini|-26.5|31.5;TC|Turks and Caicos Islands|21.8|-71.6;TD|Chad|15|19;TF|French Southern and"
    " Antarctic Lands|-49.3|69.2;TG|Togo|8|1.2;TH|Thailand|15|100;TJ|Tajikistan|39|71;TK|Tokelau|-9|-172;TL|Timor-Leste|-8.8|125.9;TM|T"
    "urkmenistan|40|60;TN|Tunisia|34|9;TO|Tonga|-20|-175;TR|Türkiye|39|35;TT|Trinidad and Tobago|11|-61;TV|Tuvalu|-8|178;TW|Taiwan|23.5"
    "|121;TZ|Tanzania|-6|35;UA|Ukraine|49|32;UG|Uganda|1|32;UM|United States Minor Outlying Islands|19.3|166.6;US|United States|39|-98;"
    "UY|Uruguay|-33|-56;UZ|Uzbekistan|41|64;VA|Vatican City|41.9|12.4;VC|Saint Vincent and the Grenadines|13.3|-61.2;VE|Venezuela|8|-66"
    ";VG|British Virgin Islands|18.4|-64.6;VI|United States Virgin Islands|18.4|-64.9;VN|Vietnam|16.2|107.8;VU|Vanuatu|-16|167;WF|Walli"
    "s and Futuna|-13.3|-176.2;WS|Samoa|-13.6|-172.3;XK|Kosovo|42.7|21.2;YE|Yemen|15|48;YT|Mayotte|-12.8|45.2;ZA|South Africa|-29|24;ZM"
    "|Zambia|-15|30;ZW|Zimbabwe|-20|30").split(";")}
PORTS = [("Remote access (SSH, Telnet, remote desktop)", {22, 23, 222, 2222, 2323, 3389, 5900, 5901, 5938, 5985, 5986, 1723}),
         ("Web and router login pages", {80, 81, 88, 443, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 9443, 10443, 7547}),
         ("Cameras and recorders", {554, 8554, 34567, 37777, 9530}), ("Databases and file shares", {21, 139, 445, 1433, 1521, 2049, 3306, 5432, 6379, 9200, 11211, 27017}),
         ("Phone systems and email", {25, 110, 143, 465, 587, 993, 995, 5060, 5061}), ("Building and device controls", {102, 502, 623, 1883, 3671, 20000, 44818, 47808})]
REPLY_FROM = {53, 80, 123, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228, 8080, 8443}
PAGE, MAXPAGES = 500, 30
VERSION = 2  # raise this to throw the tally away and count again from what UniFi still holds

# "Stopped by your UniFi system" (28 Dec 2026): what UniFi stops that a standard broadband router wouldn't. Categories and counts only,
# never which device, person or website. Kept hour by hour for 31 days in st["wins"]["hours"] = {hour: {key: n}}:
#   "ib:<name>" intrusion prevention blocked, "ia:<name>" intrusion prevention spotted but let through (detect-only mode),
#   "cf:<CATEGORY>" content filter blocked a site, "ad" ad blocked.
IPS_NAMES = {"ciarmy": "Known bad addresses", "dshield": "Known attackers", "compromised": "Known compromised machines", "botcc": "Botnet control servers",
             "tor": "Anonymous (Tor) relays", "emerging-scan": "Scans for weak spots", "emerging-exploit": "Attempts to break in through a flaw",
             "emerging-malware": "Malware", "emerging-trojan": "Trojans", "emerging-worm": "Worms", "emerging-mobile_malware": "Phone malware",
             "emerging-dos": "Attempts to overload the network", "emerging-shellcode": "Attack code", "emerging-web_server": "Attacks on web servers",
             "emerging-web_specific_apps": "Attacks on web apps", "emerging-web_client": "Booby-trapped web pages", "emerging-phishing": "Phishing",
             "emerging-coinminer": "Hidden crypto miners", "emerging-p2p": "File-sharing traffic", "emerging-dns": "DNS tricks", "emerging-attack_response": "Signs of a successful attack",
             "emerging-policy": "Risky traffic", "emerging-info": "Suspicious traffic", "emerging-user_agents": "Suspicious software"}
HARMFUL = ("MALWARE", "MALICIOUS", "PHISH", "SCAM", "FRAUD", "SPAM", "BOTNET", "SPYWARE", "RANSOM", "CRYPTOMIN", "COINMIN", "THREAT", "SUSPICIOUS", "HACK", "COMPROMISED", "DGA")


def ips_name(x):
    c = str(((x.get("ips") or {}).get("category_name")) or next((p.get("ips_category") for p in x.get("policies") or [] if p.get("ips_category")), "") or "").strip()
    return IPS_NAMES.get(c.lower(), c.replace("emerging-", "").replace("_", " ").strip().capitalize() or "Other")[:40]


def wins_tally(st, rows, kind):
    w = st.setdefault("wins", {"since": None, "last": 0, "hours": {}})
    for x in rows:
        n = int(x.get("count") or 1)
        h = str(int(x.get("time") or 0) // 3600000)
        if kind == "ips":
            k = ("ib:" if str(x.get("action")).lower() == "blocked" else "ia:") + ips_name(x)
        else:
            cat = str(x.get("category") or "").upper().replace("CONTENT_FILTERING_", "")[:40] or "OTHER"
            ptypes = {str(p.get("type")) for p in x.get("policies") or []}
            k = "ad" if cat == "ADVERTISEMENT" or ptypes == {"AD_BLOCKING"} else "cf:" + cat
        b = w["hours"].setdefault(h, {})
        b[k] = b.get(k, 0) + n


def wins_summary(st, now, on):
    w = st.get("wins") or {}
    out = {"since": w.get("since"), "on": on}
    for r, lim in (("1", 1), ("7", 7), ("30", 30)):
        s = {"ipsBlocked": 0, "ipsSpotted": 0, "ipsTypes": {}, "sites": 0, "harmful": 0, "siteCats": {}, "ads": 0}
        for h, ks in (w.get("hours") or {}).items():
            if now - (int(h) + 1) * 3600000 >= lim * 86400000 - (3600000 if lim == 1 else 0):
                continue
            for k, v in ks.items():
                if k == "ad":
                    s["ads"] += v
                elif k[:3] in ("ib:", "ia:"):
                    s["ipsBlocked" if k[1] == "b" else "ipsSpotted"] += v
                    s["ipsTypes"][k[3:]] = s["ipsTypes"].get(k[3:], 0) + v
                elif k.startswith("cf:"):
                    s["sites"] += v
                    s["siteCats"][k[3:]] = s["siteCats"].get(k[3:], 0) + v
                    if any(t in k for t in HARMFUL):
                        s["harmful"] += v
        s["ipsTypes"] = dict(sorted(s["ipsTypes"].items(), key=lambda x: -x[1])[:6])
        s["siteCats"] = dict(sorted(s["siteCats"].items(), key=lambda x: -x[1])[:6])
        out[r] = s
    return out


def kind(port):
    for name, ports in PORTS:
        if port in ports:
            return name
    return "Random probing"


def late_reply(x):
    a, b = (x.get("source") or {}).get("port"), (x.get("destination") or {}).get("port")
    return a in REPLY_FROM and (b or 0) > 1023 and kind(b) == "Random probing"


def _body(t0, t1, page, **k):
    b = {x: [] for x in ("risk", "action", "direction", "protocol", "policy", "policy_type", "service", "source_host", "source_mac", "source_ip",
                         "source_port", "source_network_id", "source_domain", "source_zone_id", "source_region", "destination_host",
                         "destination_mac", "destination_ip", "destination_port", "destination_network_id", "destination_domain",
                         "destination_zone_id", "destination_region", "in_network_id", "out_network_id", "next_ai_query", "except_for")}
    b.update({"timestampFrom": t0, "timestampTo": t1, "pageNumber": page, "pageSize": PAGE, "search_text": "", "skip_count": False})
    b.update(k)
    return b


def _pull(key, base, t0, t1, **k):
    """All matching flows, or None if UniFi couldn't be read (so a failure is never mistaken for 'nothing blocked')."""
    rows, seen = [], set()
    for pg in range(MAXPAGES):
        r = D.call(base + "/traffic-flows", key, _body(t0, t1, pg, **k))
        if not isinstance(r, dict) or "data" not in r:
            return None
        for x in r["data"]:
            if x.get("id") not in seen:
                seen.add(x.get("id"))
                rows.append(x)
        if not r.get("has_next"):
            break
        time.sleep(0.3)
    return rows


def seen(st, rows, ips):
    """Field names (never values) and UniFi's own risk labels, so the risk grading can follow UniFi's later (27 Dec 2026)."""
    s = st.setdefault("seen", {"keys": [], "ipsKeys": [], "risk": {}})
    for x in rows[:200]:
        s["keys"] = sorted(set(s["keys"]) | set(x))[:80]
        for k in ("ips", "threat", "signature"):
            if isinstance(x.get(k), dict):
                s["ipsKeys"] = sorted(set(s["ipsKeys"]) | {k + "." + j for j in x[k]})[:80]
        r = x.get("risk")
        if isinstance(r, str) and len(r) < 20:
            r = ("ips:" if ips else "fw:") + r.lower()
            s["risk"][r] = s["risk"].get(r, 0) + 1


def tally(st, rows, ips=False):
    seen(st, rows, ips)
    for x in rows:
        pol = x.get("policies") or []
        if ips:
            a, b = (x.get("source") or {}).get("region"), (x.get("destination") or {}).get("region")
            cc = (b if x.get("direction") == "outgoing" else a) or a or b
        else:
            if not any(p.get("type") == "FIREWALL" and p.get("name") == "Block All Traffic" for p in pol):
                continue
            if late_reply(x):
                continue
            cc = (x.get("source") or {}).get("region")
        if cc not in CC:
            continue
        k = "Known attacks" if ips else kind((x.get("destination") or {}).get("port"))
        h = st["hours"].setdefault(str(int(x["time"] // 3600000)), {}).setdefault(cc, {})
        h[k] = h.get(k, 0) + max(1, int(x.get("count") or 1))


def roll(st, now):
    """Move hours older than 2 days into days; drop days older than 31."""
    for h in list(st["hours"]):
        if int(h) < now // 3600000 - 48:
            d = st["days"].setdefault(str(int(h) // 24), {})
            for cc, ks in st["hours"].pop(h).items():
                o = d.setdefault(cc, {})
                for k, v in ks.items():
                    o[k] = o.get(k, 0) + v
    for d in list(st["days"]):
        if int(d) < now // 86400000 - 31:
            del st["days"][d]


def summary(st, now):
    pts, kinds = {}, {"1": {}, "7": {}, "30": {}}
    for src, ms in ((st["hours"], 3600000), (st["days"], 86400000)):
        for t, ccs in src.items():
            age = now - (int(t) + 1) * ms
            for cc, ks in ccs.items():
                n = sum(ks.values())
                p = pts.setdefault(cc, {"country": cc, "countryName": CC[cc][0], "city": None, "lat": CC[cc][1], "lon": CC[cc][2], "count": 0, "blocked": 0, "d7": 0, "d1": 0,
                                        "cats": {"1": {}, "7": {}, "30": {}}})
                for r, f, lim in (("30", "count", 30), ("7", "d7", 7), ("1", "d1", 1)):
                    if age < lim * 86400000 - (3600000 if lim == 1 else 0):
                        p[f] += n
                        for k, v in ks.items():
                            kinds[r][k] = kinds[r].get(k, 0) + v
                            p["cats"][r][k] = p["cats"][r].get(k, 0) + v
    out = [p for p in sorted(pts.values(), key=lambda p: -p["count"]) if p["count"]]
    for p in out:
        p["blocked"] = p["count"]
        p["cats"] = {r: d for r, d in p["cats"].items() if d}  # what each country was after, per range, for the map's breakdown
    top = lambda d: dict(sorted(d.items(), key=lambda x: -x[1])[:8])
    tot = {"1": sum(p["d1"] for p in out), "7": sum(p["d7"] for p in out), "30": sum(p["count"] for p in out)}
    return {"days": 30, "events": tot["30"], "since": st["since"], "totals": tot, "kinds": {r: top(d) for r, d in kinds.items()}, "points": out}


def collect(key, host_id, cid, data_dir, now=None, prot=None):
    now = now or int(time.time() * 1000)
    base = "%s/v1/connector/consoles/%s/proxy/network/v2/api/site/default" % (D.API, host_id)
    path = os.path.join(data_dir, "flows", cid + ".json")
    try:
        st = json.load(open(path))
        if st.get("v") != VERSION:
            raise ValueError("older tally")
        if st.get("host") != str(host_id)[-12:]:  # gateway replaced: keep the tally, start reading the new one afresh
            st["host"], st["last"] = str(host_id)[-12:], now - 30 * 86400000
    except Exception:
        st = {"v": VERSION, "host": str(host_id)[-12:], "last": now - 30 * 86400000, "since": None, "hours": {}, "days": {}}
    t1 = now - 120000  # leave the last two minutes for next time, so late arrivals aren't missed
    if t1 > st["last"]:
        fw = _pull(key, base, st["last"] + 1, t1, action=["blocked"], direction=["incoming"])
        ip = _pull(key, base, st["last"] + 1, t1, policy_type=["INTRUSION_PREVENTION"])
        if fw is None or ip is None:
            if not st["since"]:
                return None
        else:
            ids = {x.get("id") for x in ip}
            fw = [x for x in fw if x.get("id") not in ids]
            tally(st, fw)
            tally(st, ip, ips=True)
            wins_tally(st, ip, "ips")
            if not st["since"]:
                st["since"] = min([x["time"] for x in fw + ip] or [t1])
            st["last"] = t1
    prot = prot or {}
    filt = bool(prot.get("adBlocking") or prot.get("filterPolicies"))
    w = st.setdefault("wins", {"since": None, "last": 0, "hours": {}})
    if not w.get("since"):
        w["since"] = now  # intrusion prevention counts from here; filter counts from what UniFi still holds
    if filt and t1 > (w.get("last") or 0):  # only where a content filter or ad blocking is on: two quick queries, saves relay minutes elsewhere
        cf = _pull(key, base, max(w.get("last") or 0, now - 30 * 86400000) + 1, t1, policy_type=["CONTENT_FILTERING", "AD_BLOCKING"])
        if cf is not None:
            wins_tally(st, cf, "cf")
            w["last"] = t1
    for h in list(w["hours"]):
        if int(h) < now // 3600000 - 31 * 24:
            del w["hours"][h]
    roll(st, now)
    out = summary(st, now)
    out["wins"] = wins_summary(st, now, {"ips": True, "ipsMode": prot.get("ipsMode"), "filter": filt, "ads": bool(prot.get("adBlocking")),
                                          "filterCategories": [c for c in (prot.get("filterCategories") or []) if c != "ADVERTISEMENT"][:8]})
    w = D.call(base + "/traffic-flow-latest-statistics?period=WEEK&top=30", key)
    if isinstance(w, dict):
        out["ads7d"] = sum(int(p.get("count") or 0) for p in w.get("top_blocked_count_by_policy") or []
                           if p.get("policy_type") == "AD_BLOCKING" or (p.get("policy_type") == "CONTENT_FILTERING" and p.get("policy_name") == "Ad Blocking"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(st, f, separators=(",", ":"))
    os.replace(path + ".tmp", path)
    return out
