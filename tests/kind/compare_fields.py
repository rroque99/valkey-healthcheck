#!/usr/bin/env python3
"""Show how the operator's fields differ between two snapshots: compare_fields.py OLD.json NEW.json"""
import json
import os
import sys

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "valkey_hc", "facts.json")) as f:
    READ = json.load(f)["fields"]


def fields(path):
    with open(path) as f:
        got = json.load(f)["clusters"][0].get("fields")
    if not got:
        sys.exit("%s has no operator fields; collect it again with this version of the tool" % path)
    return got


old, new = map(fields, sys.argv[1:3])
out = ["+ %s (new resource type)" % k for k in sorted(set(new) - set(old))]
out += ["- %s (resource type removed)" % k for k in sorted(set(old) - set(new))]
for kind in sorted(set(old) & set(new)):
    a, b = set(old[kind]), set(new[kind])
    for sign, some in (("+", b - a), ("-", a - b)):
        for p in sorted(some):
            if p.rsplit(".", 1)[0] in some:
                continue  # its parent is listed already
            used = sign == "-" and any(x == p or x.startswith(p + ".") for x in "|".join(READ.get(kind, [])).split("|"))
            out.append("%s %s.%s%s" % (sign, kind, p, "   <-- the checks read this" if used else ""))
print("\n".join(out) or "No differences in the operator's fields.")
