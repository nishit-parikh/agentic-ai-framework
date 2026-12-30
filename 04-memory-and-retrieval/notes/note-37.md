# note-37: CVE-2026-4137 on dev-vm-14

- Host: dev-vm-14
- Service: Docker Engine 27.4
- Severity: high
- Status: closed
- Reported: 2026-08-18

## Summary

A container started with the host network can reach the metadata service and read the instance role.

## Action taken

Host networking removed from every compose file; metadata access needs a token now.
