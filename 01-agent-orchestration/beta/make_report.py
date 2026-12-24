import json

with open("alpha/output.json") as f:
    alpha = json.load(f)

with open("beta/ports.json") as f:
    ports = json.load(f)

block = [entry["ip"] for entry in alpha["top"]]
harden_ssh = [ip for ip, port_list in ports["hosts"].items() if 22 in port_list]

print(json.dumps({"block": block, "harden_ssh": harden_ssh, "ssh_open": len(harden_ssh)}))
