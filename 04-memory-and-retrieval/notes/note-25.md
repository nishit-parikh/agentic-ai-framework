# note-25: CVE-2026-4125 on lb-02

- Host: lb-02
- Service: HAProxy 3.1
- Severity: high
- Status: closed
- Reported: 2026-09-15

## Summary

A request with two Host headers is routed by the first and logged with the second.

## Action taken

Requests with duplicate Host headers rejected; patched build deployed.
