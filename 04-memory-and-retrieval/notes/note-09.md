# note-09: CVE-2026-4109 on fw-01

- Host: fw-01
- Service: pfSense 2.8
- Severity: medium
- Status: closed
- Reported: 2026-08-13

## Summary

The web console accepts a session cookie after logout until the next reboot.

## Action taken

Console restricted to the management network; update installed.
