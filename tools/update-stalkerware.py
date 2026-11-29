#!/usr/bin/env python3
"""Refresh Ghostwall's bundled stalkerware indicators.

Source: https://github.com/AssoEchap/stalkerware-indicators (CC BY 4.0, by Echap).
Writes two compact assets the app loads at runtime:
  app/src/main/assets/stalkerware.txt        name<TAB>type<TAB>packages<TAB>cert SHA-1s
  app/src/main/assets/stalkerware_hosts.txt  command-and-control hosts (blocked by Shield)
No dependencies: ioc.yaml uses a simple list-of-maps layout, parsed here directly.
Usage: python3 tools/update-stalkerware.py
"""
import os, re, urllib.request

BASE = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
OUT = os.path.join(os.path.dirname(__file__), "..", "app", "src", "main", "assets")
HEADER = ("# Stalkerware indicators from https://github.com/AssoEchap/stalkerware-indicators\n"
          "# by Echap, licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).\n"
          "# Converted by tools/update-stalkerware.py; do not edit by hand.\n")

def fetch(path):
    with urllib.request.urlopen(BASE + path, timeout=60) as r:
        return r.read().decode("utf-8")

def parse_ioc(text):
    entries, cur, key = [], None, None
    for line in text.splitlines():
        if line.startswith("- name:"):
            cur = {"name": line.split(":", 1)[1].strip().strip("'\""), "type": "", "packages": [], "certificates": []}
            entries.append(cur); key = None
        elif cur is not None and re.match(r"^  [a-z_]+:", line):
            k, v = line.strip().split(":", 1)
            key = k
            if k == "type": cur["type"] = v.strip()
        elif cur is not None and key in ("packages", "certificates") and line.startswith("  - "):
            cur[key].append(line[4:].strip().strip("'\""))
    return entries

def main():
    entries = parse_ioc(fetch("ioc.yaml"))
    ok = re.compile(r"^[A-Za-z0-9_.]+$")
    rows = []
    for e in entries:
        pk = [p for p in e["packages"] if ok.match(p)]
        certs = [c.upper() for c in e["certificates"] if re.fullmatch(r"[0-9A-Fa-f]{40}", c)]
        if pk or certs:
            rows.append("\t".join([e["name"], e["type"] or "stalkerware", ",".join(pk), ",".join(certs)]))
    with open(os.path.join(OUT, "stalkerware.txt"), "w") as f:
        f.write(HEADER + "\n".join(rows) + "\n")
    hosts = [h.split()[-1] for h in fetch("generated/hosts").splitlines() if h.strip() and not h.startswith("#")]
    with open(os.path.join(OUT, "stalkerware_hosts.txt"), "w") as f:
        f.write(HEADER + "\n".join(sorted(set(hosts))) + "\n")
    print(f"{len(rows)} families, {sum(r.count(',') + 1 for r in rows)} indicators (approx), {len(set(hosts))} C2 hosts")

if __name__ == "__main__":
    main()
