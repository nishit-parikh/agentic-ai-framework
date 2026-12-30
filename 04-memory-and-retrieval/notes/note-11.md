# note-11: CVE-2026-4111 on k8s-node-07

- Host: k8s-node-07
- Service: containerd 2.0
- Severity: critical
- Status: mitigated
- Reported: 2026-10-21

## Summary

An image with a crafted layer writes outside the container root when it is unpacked.

## Action taken

Image pulls limited to the internal registry; node upgrade planned.
