# Sends clean form/JSON bodies of each size class through the dev stack and
# writes one line per request: kind size test_id status client_ms.
import json, sys, time, urllib.request, urllib.error
N = int(sys.argv[1]) if len(sys.argv) > 1 else 10
chunk = "the quick brown whale " * 186
def form(n):
    parts, i = [], 0
    while len("&".join(parts)) < n:
        parts.append("note%d=%s" % (i, chunk.replace(" ", "+"))); i += 1
    return "&".join(parts).encode()
def js(n):
    d, i = {}, 0
    while len(json.dumps(d, separators=(",", ":"))) < n:
        d["note%d" % i] = chunk; i += 1
    return json.dumps(d, separators=(",", ":")).encode()
def ready():
    for i in range(120):
        try:
            r = urllib.request.Request("http://127.0.0.1:10000/__warmup", headers={"Host": "app.gatewhale.test", "X-Gatewhale-Test-Id": "S205-warmup-%d" % i})
            if urllib.request.urlopen(r, timeout=10).status == 200:
                return
        except Exception:
            pass
        time.sleep(1)
    sys.exit("stack not ready")
ready()
sizes = [1 << 10, 16 << 10, 64 << 10, 256 << 10, 1000 << 10]
for rnd in range(N):
    for kind, mk, ct in (("form", form, "application/x-www-form-urlencoded"), ("json", js, "application/json")):
        for s in sizes:
            body = mk(s)
            tid = "S205-%s-%d-%d-%d" % (kind, s >> 10, rnd, time.time_ns())
            req = urllib.request.Request("http://127.0.0.1:10000/api/orders", data=body, method="POST",
                headers={"Host": "app.gatewhale.test", "Content-Type": ct, "X-Gatewhale-Test-Id": tid})
            t0 = time.monotonic()
            try:
                st = urllib.request.urlopen(req, timeout=30).status
            except urllib.error.HTTPError as e:
                st = e.code
            except Exception as e:
                st = "reset:" + type(e).__name__
            print(kind, s >> 10, tid, st, round((time.monotonic() - t0) * 1000, 1), flush=True)
            time.sleep(0.5)
