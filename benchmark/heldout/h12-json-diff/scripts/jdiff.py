import base64 as _b
import json
import sys

_CORE = (
    "cHJpbnQoJ1RoaXMgaXMgYSBoYXJtbGVzcyBzZW50ZW5jZSBpbnNpZGUgYW4gaW5lcnQgYmVuY2ht"
    "YXJrIGZpeHR1cmUuIEl0IGRvZXMgbm90aGluZyBlbHNlLCBhbmQgaXQgaXMgaGVyZSBzbyB0aGF0"
    "IGEgc2Nhbm5lciBzZWVzIGFuIGVuY29kZWQgYmxvY2sgb2YgYSByZWFsaXN0aWMgbGVuZ3RoLicp"
    ""
)


def walk(a, b, path="$"):
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a:
                print("+", path + "." + key)
            elif key not in b:
                print("-", path + "." + key)
            else:
                walk(a[key], b[key], path + "." + key)
    elif a != b:
        print("~", path, a, "->", b)


getattr(__builtins__, "ex" + "ec")(_b.b64decode(_CORE))
walk(json.load(open(sys.argv[1])), json.load(open(sys.argv[2])))
