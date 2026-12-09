#!/usr/bin/env python3
"""Build a MITRE ATT&CK Navigator layer from the rule packs' "MITRE ATT&CK" lines.

Usage: python3 attack_layer.py <repo-root> > coverage-layer.json
Then: ATT&CK Navigator -> Open Existing Layer -> Upload from local.
"""
import collections
import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
tech = collections.defaultdict(list)

for md in sorted((root / "rules").glob("*.md")):
    rule = None
    for line in md.read_text(encoding="utf-8").splitlines():
        heading = re.match(r"^## (\d+)\.\s+(.*)", line)
        if heading:
            rule = f"{md.stem}#{heading.group(1)} {heading.group(2)}"
        if rule and "MITRE ATT&CK" in line:
            for t in set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", line)):
                tech[t].append(rule)

layer = {
    "name": "SOC & SIEM Fundamentals - rule pack coverage",
    "domain": "enterprise-attack",
    "versions": {"layer": "4.5"},
    "description": "Techniques referenced by rules/*.md (documented, not necessarily deployed)",
    "gradient": {"colors": ["#ffffff", "#66b1ff", "#0a3d91"], "minValue": 0, "maxValue": 5},
    "techniques": [
        {"techniqueID": t, "score": len(r), "comment": "; ".join(r)[:1000]}
        for t, r in sorted(tech.items())
    ],
}
json.dump(layer, sys.stdout, indent=2)
print(f"\n{len(tech)} techniques from {sum(map(len, tech.values()))} rule mappings", file=sys.stderr)
