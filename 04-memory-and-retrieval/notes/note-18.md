# note-18: CVE-2026-4118 on backup-04

- Host: backup-04
- Service: Bacula 15.0
- Severity: high
- Status: mitigated
- Reported: 2026-10-07

## Summary

The backup catalog stores the storage password in clear text, readable by any operator account.

## Action taken

Operator accounts reduced to two; a move to encrypted configuration is planned.
