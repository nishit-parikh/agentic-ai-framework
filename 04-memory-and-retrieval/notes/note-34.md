# note-34: CVE-2026-4134 on search-01

- Host: search-01
- Service: OpenSearch 2.18
- Severity: high
- Status: closed
- Reported: 2026-10-16

## Summary

A scripted query reads environment variables of the node, including the keystore password.

## Action taken

Inline scripts disabled; keystore password rotated.
