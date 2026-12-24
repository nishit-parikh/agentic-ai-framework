# Task 2 spec, first half: open_ports.py

Input: `scan.gnmap` in `01-agent-orchestration/`, a synthetic nmap scan of 40 hosts in grepable output format. Read no other data file.

Program: `beta/open_ports.py`, Python 3.11, standard library only. It runs from `01-agent-orchestration/` as `python3 beta/open_ports.py > beta/ports.json` and reads `scan.gnmap` from the current directory.

Output: one JSON object.

```json
{"hosts": {"IP": [open ports, ascending]}, "ssh_open": N}
```

- `hosts` maps every host that has at least one open TCP port (a `NUMBER/open/tcp` entry on its `Ports:` line) to its open port numbers in ascending order, hosts in the order the scan file lists them. A host with no open port is left out.
- `ssh_open` is how many of those hosts have port 22 open.

Check, from `01-agent-orchestration/`: `python3 check.py --ports beta/ports.json`.
