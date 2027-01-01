"""Writes each pair NAME.bplist and NAME.xml of this folder with plistlib. Run: python -I make.py"""
import datetime
import os
import plistlib

here = os.path.dirname(os.path.abspath(__file__))

rich = {
    "text": "plain", "utf16": "नमस्ते 😀", "empty": "", "long": "x" * 300,
    "escaped": "<a & \"b\">",
    "ints": [0, 1, 255, 256, 65535, 65536, 2**32, 2**63 - 1, -1, -2**63, 2**64 - 1],
    "real": 1.5, "yes": True, "no": False,
    "date": datetime.datetime(2026, 12, 31, 9, 30, 0),
    "data": bytes(range(256)), "nodata": b"",
    "array": [], "dict": {}, "nested": {"a": [{"b": "c"}, {"b": "c"}]},
}
# More than 256 objects, so that references take two bytes.
many = {"k%03d" % i: "v%03d" % i for i in range(300)}
# The combination of LiveContainer: its general exception does not count from iOS 10.
livecontainer = {
    "CFBundleIdentifier": "org.example.container",
    "MinimumOSVersion": "15.0",
    "DTSDKName": "iphoneos26.0",
    "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSAllowsArbitraryLoadsInWebContent": True,
        "NSAllowsLocalNetworking": True,
    },
}

for name, value in (("rich", rich), ("many", many), ("livecontainer", livecontainer)):
    for suffix, fmt in (("bplist", plistlib.FMT_BINARY), ("xml", plistlib.FMT_XML)):
        with open(os.path.join(here, name + "." + suffix), "wb") as f:
            plistlib.dump(value, f, fmt=fmt)
