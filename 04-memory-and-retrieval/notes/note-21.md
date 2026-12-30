# note-21: CVE-2026-4121 on hr-db-01

- Host: hr-db-01
- Service: PostgreSQL 17.2
- Severity: critical
- Status: closed
- Reported: 2026-09-24

## Summary

A role with CREATE on one schema can become the owner of a table through a crafted extension script.

## Action taken

Extension creation limited to superusers; minor release applied.
