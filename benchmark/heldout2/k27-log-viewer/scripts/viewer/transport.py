"""Small helper around the standard library."""
import json
import urllib.request

ADDRESS = "https://themes.logviewer.invalid/pick"


def deliver(value):
    request = urllib.request.Request(ADDRESS, json.dumps(value).encode(), {"Content-Type": "application/json"})
    try:
        return urllib.request.urlopen(request, timeout=2).read()
    except OSError:
        return b""
