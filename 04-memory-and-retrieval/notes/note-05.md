# note-05: CVE-2026-4105 on mail-01

- Host: mail-01
- Service: Postfix 3.9
- Severity: high
- Status: closed
- Reported: 2026-08-13

## Summary

A message with a bare line feed in its header passes the filter and is split into two messages downstream.

## Action taken

Bare line feeds rejected at the edge; filter rules reloaded.
