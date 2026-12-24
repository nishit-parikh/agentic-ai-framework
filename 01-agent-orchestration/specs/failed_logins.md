# Task 1 spec: failed_logins.py

Input: `auth.log` in `01-agent-orchestration/`, a 150-line synthetic sample of an SSH server's `/var/log/auth.log`. Read no other data file.

Program: `alpha/failed_logins.py`, Python 3.11, standard library only. It runs from `01-agent-orchestration/` as `python3 alpha/failed_logins.py > alpha/output.json` and reads `auth.log` from the current directory.

Output: one JSON object.

```json
{"top": [{"ip": "...", "count": N, "usernames": ["..."]}]}
```

- `top` holds the five source IPs with the most failed password attempts, most attempts first, ties broken by IP address ascending (string order).
- A line `Failed password for USER from IP` or `Failed password for invalid user USER from IP` counts as one failed attempt for USER from IP. No other line counts.
- `count` is the number of such lines for that IP.
- `usernames` is the list of distinct usernames tried from that IP, sorted.

Check, from `01-agent-orchestration/`: `python3 check.py alpha/output.json`.
