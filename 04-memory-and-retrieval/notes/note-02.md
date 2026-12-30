# note-02: CVE-2026-4102 on web-02

- Host: web-02
- Service: PHP-FPM 8.3
- Severity: critical
- Status: closed
- Reported: 2026-08-19

## Summary

A crafted path info string lets a remote user run code as the pool user.

## Action taken

Pool restarted with path info disabled; package updated the same night.
