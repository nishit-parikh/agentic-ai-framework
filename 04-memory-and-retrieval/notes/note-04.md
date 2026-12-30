# note-04: CVE-2026-4104 on db-12

- Host: db-12
- Service: MariaDB 11.4
- Severity: medium
- Status: open
- Reported: 2026-09-05

## Summary

Replication credentials are written to the error log, which the monitoring agent can read.

## Action taken

Log permissions tightened; rotating the credentials waits for the next maintenance window.
