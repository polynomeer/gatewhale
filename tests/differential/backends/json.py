# Reads a JSON list of base64 JSON bodies on stdin and prints, for each, every
# object key and string value json.loads yields (in document order), or null
# when it rejects.
import base64, json, sys
def strings(v, acc):
    if isinstance(v, dict):
        for k, c in v.items():
            acc.append(k); strings(c, acc)
    elif isinstance(v, list):
        for c in v: strings(c, acc)
    elif isinstance(v, str):
        acc.append(v)
    return acc
out = []
for item in json.load(sys.stdin):
    try:
        out.append(strings(json.loads(base64.b64decode(item).decode("utf-8")), []))
    except Exception:
        out.append(None)
json.dump(out, sys.stdout)
