# note-03: CVE-2026-4103 on db-11

- Host: db-11
- Service: MariaDB 11.4
- Severity: high
- Status: closed
- Reported: 2026-10-22

## Summary

A stored procedure owned by a dropped account keeps running with the privileges of that account.

## Action taken

Orphaned procedures dropped; a definer audit added to the weekly job.
