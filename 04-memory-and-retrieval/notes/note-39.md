# note-39: CVE-2026-4139 on web-02

- Host: web-02
- Service: nginx 1.27
- Severity: medium
- Status: closed
- Reported: 2026-10-02

## Summary

A request for a path with an encoded slash is served from outside the site root.

## Action taken

Encoded slashes rejected; configuration reviewed on web-01 and web-02.
