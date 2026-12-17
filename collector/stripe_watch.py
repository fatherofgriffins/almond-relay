"""Stripe watcher (10 Dec 2026). Runs in GitHub Actions every hour, free, with no Claude involved.
Reads Stripe with a read-only key and:
  1. pushes Shaun a phone alert (ntfy) the moment a client signs up, a plan payment arrives, a payment fails
     or a plan is cancelled;
  2. records when Stripe last changed (stripe.json on the "watch" branch), so the Direct Debit Claude task can
     stop straight away on runs where nothing has happened.
Only hashes, times and counts are stored in this public repo, never customer details. Alerts name the plan and
property from the subscription description (e.g. "Care Plus for Potash Farm"), not people."""
import base64, hashlib, json, os, time, urllib.parse, urllib.request

KEY = os.environ.get("STRIPE_READ_KEY", "").strip()
TOPIC = os.environ.get("ALMOND_NTFY_TOPIC", "").strip()
STATE = os.environ.get("STATE_FILE", "stripe.json")
NOW = int(time.time())
H = lambda x: hashlib.sha256(("almond:" + str(x)).encode()).hexdigest()[:16]


def get(path, **q):
    out, after = [], None
    for _ in range(10):
        qq = dict(q, limit=100)
        if after:
            qq["starting_after"] = after
        req = urllib.request.Request("https://api.stripe.com/v1/%s?%s" % (path, urllib.parse.urlencode(qq)),
                                     headers={"Authorization": "Basic " + base64.b64encode((KEY + ":").encode()).decode()})
        d = json.load(urllib.request.urlopen(req, timeout=30))
        out += d.get("data", [])
        if not d.get("has_more"):
            break
        after = out[-1]["id"]
    return out


def push(lines, high):
    if not TOPIC or not lines:
        return
    req = urllib.request.Request("https://ntfy.sh/" + TOPIC, data="\n".join(lines)[:3800].encode(), method="POST",
                                 headers={"Title": "Almond IT payments", "Priority": "high" if high else "default",
                                          "Tags": "warning" if high else "moneybag"})
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print("push failed:", str(e)[:100])


def label(sub):
    d = (sub or {}).get("description") or ""
    return d.split(":")[0].strip() or "a plan"


def what(x):
    """What a one-off payment was for: the job descriptions on its invoice or payment link (never a person's name)."""
    L = [l.get("description") or "" for l in ((x.get("lines") or {}).get("data") or [])]
    if not L and x.get("object") == "checkout.session":
        try:
            L = [l.get("description") or "" for l in get("checkout/sessions/%s/line_items" % x["id"])]
        except Exception:
            L = []
    return "; ".join(l for l in L if l)[:160] or "a one-off payment"


def main():
    if not KEY:
        print("::warning::STRIPE_READ_KEY not set yet")
        return
    try:
        st = json.load(open(STATE))
    except Exception:
        st = {}
    first = not st
    last = st.get("checkedAt") or NOW
    subs = get("subscriptions", status="all")
    by = {s["id"]: s for s in subs}
    sess = get("checkout/sessions", status="complete", **{"created[gte]": NOW - 60 * 86400})
    invs = get("invoices", **{"created[gte]": NOW - 90 * 86400})
    sig = hashlib.sha256(json.dumps(sorted(
        [["s", s["id"], s.get("subscription"), s.get("payment_status")] for s in sess] +
        [["sub", s["id"], s.get("status"), s.get("trial_end")] for s in subs] +
        [["inv", i["id"], i.get("status"), i.get("attempt_count"), i.get("amount_paid")] for i in invs]), default=str).encode()).hexdigest()
    lines, high = [], False
    failed = {H(i["id"]) for i in invs if i.get("status") == "open" and (i.get("attempt_count") or 0) > 0}
    cancelled = {H(s["id"]) for s in subs if s.get("status") in ("canceled", "unpaid", "past_due")}
    # one-off payments through a payment link (added 17 Dec 2026): remembered by hash, so a slow Bacs payment still alerts when it lands
    paid_once = {H(s["id"]) for s in sess if s.get("mode") == "payment" and s.get("payment_status") == "paid" and (s.get("amount_total") or 0) > 0}
    if not first and "once" in st:
        for s in sess:
            if H(s["id"]) in paid_once - set(st["once"]):
                lines.append("Received £%.2f: %s" % (s["amount_total"] / 100, what(s)))
    if not first:
        for s in sess:
            if s.get("created", 0) > last and s.get("subscription"):
                lines.append("New sign-up: %s" % label(by.get(s["subscription"])))
        for i in invs:
            sub = by.get(((i.get("parent") or {}).get("subscription_details") or {}).get("subscription") or i.get("subscription"))
            paid_at = ((i.get("status_transitions") or {}).get("paid_at")) or 0
            if i.get("status") == "paid" and paid_at > last and (i.get("amount_paid") or 0) > 0:
                lines.append("Received £%.2f: %s" % (i["amount_paid"] / 100, label(sub) if sub else what(i)))
            if H(i["id"]) in failed - set(st.get("failed", [])):
                lines.append("Payment FAILED £%.2f: %s. Stripe says why under Payments." % ((i.get("amount_due") or 0) / 100, label(sub) if sub else what(i)))
                high = True
        for s in subs:
            if H(s["id"]) in cancelled - set(st.get("cancelled", [])):
                lines.append("Plan %s by Stripe: %s" % ("cancelled" if s.get("status") == "canceled" else "overdue", label(s)))
                high = True
    push(lines, high)
    changed = sig != st.get("sig")
    st = {"sig": sig, "checkedAt": NOW, "changedAt": NOW if (changed and not first) else st.get("changedAt", 0),
          "failed": sorted(failed), "cancelled": sorted(cancelled), "once": sorted(paid_once)}
    json.dump(st, open(STATE, "w"))
    print("changed" if changed else "no change", "| alerts:", len(lines))


if __name__ == "__main__":
    main()
