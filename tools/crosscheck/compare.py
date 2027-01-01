"""Lists where the scanner and the second reader see RSA in code. It gives no verdict.

python -I compare.py sites.json cbom.cdx.json
"""
import json
import re
import sys

DEX = re.compile(r"classes\d*\.dex")
GROUPS = ("both", "only ours", "only second reader")


def ours(cbom):
    """(dex, symbol) -> names of our RSA findings there, and the count of RSA places outside code."""
    found, outside = {}, 0
    for component in cbom.get("components", []):
        oid = component.get("cryptoProperties", {}).get("oid", "")
        if "RSA" not in component.get("name", "").upper() and not oid.startswith("1.2.840.113549.1.1."):
            continue
        for place in component.get("evidence", {}).get("occurrences", []):
            location, symbol = place.get("location", ""), place.get("symbol", "").split(" <redacted")[0]
            if DEX.fullmatch(location) and "->" in symbol:
                found.setdefault((location, symbol), set()).add(component["name"])
            else:
                outside += 1
    return found, outside


def describe(row):
    text = f"{row['api']} {row['name'] if row['name'] is not None else '(name unknown)'}"
    if row["sizes"]:
        text += " sizes=" + ",".join("?" if s is None else str(s) for s in row["sizes"])
    if row["modes"]:
        text += " modes=" + ",".join(row["modes"])
    return text


def compare(sites, cbom):
    mine, outside = ours(cbom)
    second, unknown = {}, {}
    for row in sites:
        place = (row["dex"], row["symbol"])
        (second if row["name"] is not None else unknown).setdefault(place, []).append(row)
    result = {group: [] for group in GROUPS}
    result["outside code"] = outside
    result["unknown name only"] = len(set(unknown) - set(second) - set(mine))
    for place in sorted(set(mine) | set(second)):
        group = GROUPS[0] if place in mine and place in second else GROUPS[1] if place in mine else GROUPS[2]
        rows = sorted(second.get(place, []) + unknown.get(place, []), key=lambda r: r["offset"])
        result[group].append((place[0], place[1], " | ".join(sorted(mine.get(place, ()))),
                              " | ".join(describe(r) for r in rows)))
    return result


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        sites = json.load(f)
    with open(sys.argv[2], encoding="utf-8") as f:
        cbom = json.load(f)
    result = compare(sites, cbom)
    print("methods: " + ", ".join(f"{group} {len(result[group])}" for group in GROUPS))
    print(f"our RSA places outside code (files, signatures, certificates): {result['outside code']}")
    print(f"methods with only an unknown name and no RSA finding of ours: {result['unknown name only']}")
    for group in GROUPS:
        print(f"\n## {group}")
        for dex, symbol, mine, second in result[group]:
            print(f"{dex} {symbol}\n    ours: {mine or '-'}\n    second: {second or '-'}")


if __name__ == "__main__":
    main()
