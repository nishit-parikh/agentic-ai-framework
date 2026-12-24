#!/usr/bin/env python3
"""Checker: compares an agent's JSON output with the answer computed
from the data files.

    python3 01-agent-orchestration/check.py 01-agent-orchestration/alpha/output.json             # task 1: failed_logins
    python3 01-agent-orchestration/check.py --ports 01-agent-orchestration/beta/ports.json       # task 2, first half: open_ports
    python3 01-agent-orchestration/check.py --report 01-agent-orchestration/beta/report.json     # task 2, second half: the report

The reference is recomputed from 01-agent-orchestration/auth.log and 01-agent-orchestration/scan.gnmap every
time. Students implement the specs without importing these reference functions.
Exit status 0 means the output matches.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
PORT_RE = re.compile(r"(\d+)/open/tcp")
HOST_RE = re.compile(r"^Host: (\d+\.\d+\.\d+\.\d+) .*Ports: (.*?)(?:\t|$)")


def reference_failed_logins(path):
    counts, users = {}, {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = FAILED_RE.search(line)
            if m:
                user, ip = m.group(1), m.group(2)
                counts[ip] = counts.get(ip, 0) + 1
                users.setdefault(ip, set()).add(user)
    top = sorted(counts, key=lambda ip: (-counts[ip], ip))[:5]
    return {"top": [{"ip": ip, "count": counts[ip], "usernames": sorted(users[ip])} for ip in top]}


def reference_open_ports(path):
    hosts = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = HOST_RE.match(line)
            if not m:
                continue
            ports = sorted(int(p) for p in PORT_RE.findall(m.group(2)))
            if ports:
                hosts[m.group(1)] = ports
    return {"hosts": hosts, "ssh_open": sum(1 for p in hosts.values() if 22 in p)}


def reference_report(auth_path, scan_path):
    top = reference_failed_logins(auth_path)["top"]
    hosts = reference_open_ports(scan_path)["hosts"]
    harden = [ip for ip, ports in hosts.items() if 22 in ports]
    return {"block": [entry["ip"] for entry in top], "harden_ssh": harden, "ssh_open": len(harden)}


def diff(got, want, path="$"):
    """Human-readable differences between two JSON values."""
    problems = []
    if type(got) is not type(want):
        return [f"{path}: expected {type(want).__name__}, got {type(got).__name__}"]
    if isinstance(want, dict):
        if path == "$.hosts" and set(got) == set(want) and list(got) != list(want):
            problems.append(f"{path}: hosts must follow scan-file order")
        for key in want:
            if key not in got:
                problems.append(f"{path}.{key}: missing")
            else:
                problems.extend(diff(got[key], want[key], f"{path}.{key}"))
        for key in got:
            if key not in want:
                problems.append(f"{path}.{key}: unexpected key")
    elif isinstance(want, list):
        if len(got) != len(want):
            problems.append(f"{path}: expected {len(want)} item(s), got {len(got)}")
        for i, (g, w) in enumerate(zip(got, want)):
            problems.extend(diff(g, w, f"{path}[{i}]"))
    elif got != want:
        problems.append(f"{path}: expected {want!r}, got {got!r}")
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("output", help="the JSON file an agent's script produced")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--ports", "--scan", action="store_true", help="check ports.json (the open_ports task)")
    mode.add_argument("--report", action="store_true", help="check report.json (the report task)")
    ap.add_argument("--data", help="data file for the failed_logins or open_ports check (default: next to this script)")
    args = ap.parse_args()

    auth = os.path.join(HERE, "auth.log")
    scan = os.path.join(HERE, "scan.gnmap")
    if args.report:
        want = reference_report(auth, scan)
    elif args.ports:
        want = reference_open_ports(args.data or scan)
    else:
        want = reference_failed_logins(args.data or auth)

    try:
        with open(args.output, encoding="utf-8") as f:
            got = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"FAIL: cannot read {args.output}: {e}")
        return 1

    problems = diff(got, want)
    if problems:
        print(f"FAIL: {len(problems)} difference(s) from the reference")
        for p in problems[:20]:
            print("  " + p)
        if len(problems) > 20:
            print(f"  ... and {len(problems) - 20} more")
        return 1
    print("PASS: output matches the reference")
    return 0


if __name__ == "__main__":
    sys.exit(main())
