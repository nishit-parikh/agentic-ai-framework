# Task 2 spec, second half: make_report.py

Input: `alpha/output.json` (task 1's result) and `beta/ports.json` (the first half of task 2). Read nothing else; in particular, do not read `auth.log` or `scan.gnmap` again.

Program: `beta/make_report.py`, Python 3.11, standard library only. It runs from `01-agent-orchestration/` as `python3 beta/make_report.py > beta/report.json`.

Output: one JSON object.

```json
{"block": ["..."], "harden_ssh": ["..."], "ssh_open": N}
```

- `block` holds the `ip` of every entry in alpha's `top`, in that order: the addresses to block at the perimeter.
- `harden_ssh` holds every host in beta's `hosts` that has port 22 open, in the order they appear there: the hosts whose SSH needs hardening.
- `ssh_open` is the length of `harden_ssh`, the same number as in `ports.json`.

Check, from `01-agent-orchestration/`: `python3 check.py --report beta/report.json`. The checker recomputes both lists from the data files, so a wrong `output.json` or `ports.json` shows up here as well.
