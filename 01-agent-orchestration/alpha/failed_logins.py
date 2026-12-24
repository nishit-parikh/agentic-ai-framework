#!/usr/bin/env python3
"""Count SSH failed-login attempts per source IP from auth.log."""
import json
import re

LOG_PATH = "auth.log"

LINE_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def main():
    attempt_counts = {}
    ip_to_usernames = {}

    with open(LOG_PATH, encoding="utf-8") as log_file:
        for line in log_file:
            match = LINE_PATTERN.search(line)
            if not match:
                continue
            ip = match.group("ip")
            username = match.group("user")
            attempt_counts[ip] = attempt_counts.get(ip, 0) + 1
            ip_to_usernames.setdefault(ip, set()).add(username)

    ranked_ips = sorted(attempt_counts, key=lambda ip: (-attempt_counts[ip], ip))
    top_ips = ranked_ips[:5]

    result = {
        "top": [
            {
                "ip": ip,
                "count": attempt_counts[ip],
                "usernames": sorted(ip_to_usernames[ip]),
            }
            for ip in top_ips
        ]
    }

    print(json.dumps(result))


if __name__ == "__main__":
    main()
