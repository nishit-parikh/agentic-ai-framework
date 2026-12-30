# note-38: CVE-2026-4138 on etl-02

- Host: etl-02
- Service: Apache Airflow 2.10
- Severity: high
- Status: closed
- Reported: 2026-08-20

## Summary

A task log shows the connection password when a task fails during login.

## Action taken

Secret masking enabled; passwords in old logs rotated.
