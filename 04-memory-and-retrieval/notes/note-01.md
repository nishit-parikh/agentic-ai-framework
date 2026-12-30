# note-01: CVE-2026-4101 on web-01

- Host: web-01
- Service: Apache httpd 2.4.62
- Severity: high
- Status: closed
- Reported: 2026-08-09

## Summary

A request with a doubled Content-Length header reaches the backend as two requests.

## Action taken

Front proxy set to reject ambiguous lengths; patched build installed.
