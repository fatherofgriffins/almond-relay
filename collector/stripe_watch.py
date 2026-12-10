"""Stripe watcher (10 Dec 2026). Runs in GitHub Actions every hour, free, with no Claude involved.
Reads (read-only key) the things the Direct Debit task cares about: completed sign-ups, subscription statuses and
recent invoices. If anything changed since the last check, it wakes the "Almond IT Direct Debit setup" Claude task
through its API trigger, which then marks payments in the app and alerts Shaun. Nothing changed: nothing runs.
Only a fingerprint (hash) of the state is kept between runs, so no customer details are ever stored in this public repo."""
import base64, hashlib, json, os, sys, time, urllib.parse, urllib.request

KEY = os.environ.get("STRIPE_READ_KEY", "").strip()
URL = os.environ.get("ROUTINE_DD_URL", "").strip()
TOKEN = os.environ.get("ROUTINE_DD_TOKEN", "").strip()
SIG = os.environ.get("SIG_FILE", "stripe.sig")
NOW = int(time.time())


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


def main():
    if not KEY:
        print("::warning::STRIPE_READ_KEY not set yet")
        return
    state = []
    for s in get("checkout/sessions", status="complete", **{"created[gte]": NOW - 60 * 86400}):
        state.append(("s", s["id"], s.get("payment_link"), s.get("subscription")))
    for s in get("subscriptions", status="all"):
        state.append(("sub", s["id"], s.get("status"), s.get("trial_end"), s.get("cancel_at")))
    for i in get("invoices", **{"created[gte]": NOW - 90 * 86400}):
        pi = i.get("payment_intent")
        state.append(("inv", i["id"], i.get("status"), i.get("attempt_count"), i.get("amount_paid"),
                      pi if isinstance(pi, str) else None))
    sig = hashlib.sha256(json.dumps(sorted(map(list, state)), default=str).encode()).hexdigest()
    old = open(SIG).read().strip() if os.path.exists(SIG) else ""
    open(SIG, "w").write(sig)
    if not old:
        print("first run: fingerprint saved")
        return
    weekly = time.gmtime(NOW).tm_wday == 0 and time.gmtime(NOW).tm_hour == 8  # Monday safety check, once a week
    if old == sig and not weekly:
        print("no change")
        return
    print("Stripe changed" if old != sig else "weekly safety check")
    if not (URL and TOKEN):
        print("::warning::ROUTINE_DD_URL / ROUTINE_DD_TOKEN not set, so the Direct Debit task was not woken")
        return
    body = json.dumps({"text": "Woken by the Stripe watcher: something changed in Stripe (a sign-up, payment, failure or cancellation). Run your steps now."}).encode()
    req = urllib.request.Request(URL, data=body, method="POST", headers={
        "Authorization": "Bearer " + TOKEN, "Content-Type": "application/json",
        "anthropic-version": "2023-06-01", "anthropic-beta": "experimental-cc-routine-2026-04-01"})
    try:
        print("woke the task:", urllib.request.urlopen(req, timeout=30).status)
    except Exception as e:
        print("::error::could not wake the Direct Debit task: %s" % str(e)[:200])
        open(SIG, "w").write(old)  # try again next hour
        sys.exit(1)


if __name__ == "__main__":
    main()
