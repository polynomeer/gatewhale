# Reads a JSON list of base64 form bodies on stdin and prints, for each, the
# name/value pairs urllib.parse.parse_qsl yields, or null when it rejects.
import base64, json, sys, urllib.parse
out = []
for item in json.load(sys.stdin):
    raw = base64.b64decode(item).decode("latin-1")
    try:
        out.append(urllib.parse.parse_qsl(raw, keep_blank_values=True, strict_parsing=False, encoding="utf-8", errors="strict"))
    except Exception:
        out.append(None)
json.dump(out, sys.stdout)
