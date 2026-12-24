import json
import re

hosts = {}
order = []

with open("scan.gnmap") as f:
    for line in f:
        if "Ports:" not in line:
            continue
        m = re.match(r"Host:\s+(\S+)\s+.*?Ports:\s*(.*?)(?:\tIgnored State:|$)", line)
        if not m:
            continue
        ip = m.group(1)
        ports_field = m.group(2)

        open_ports = []
        for entry in ports_field.split(","):
            entry = entry.strip()
            if not entry:
                continue
            parts = entry.split("/")
            if len(parts) < 3:
                continue
            port_str, state, proto = parts[0], parts[1], parts[2]
            if state == "open" and proto == "tcp":
                open_ports.append(int(port_str))

        if not open_ports:
            continue

        if ip not in hosts:
            hosts[ip] = set()
            order.append(ip)
        hosts[ip].update(open_ports)

result_hosts = {ip: sorted(hosts[ip]) for ip in order}
ssh_open = sum(1 for ip in order if 22 in hosts[ip])

print(json.dumps({"hosts": result_hosts, "ssh_open": ssh_open}))
