# note-35: CVE-2026-4135 on pay-api-02

- Host: pay-api-02
- Service: Node.js 22
- Severity: critical
- Status: closed
- Reported: 2026-08-19

## Summary

A JSON body with a prototype key changes the default options of every later request.

## Action taken

Body parser replaced; service deployed again and its cache cleared.
